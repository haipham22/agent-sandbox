// docker.go is the UI's small client for the inner dockerd unix socket. The
// UI is the owner's local page, so it bypasses the policy proxy and may call
// management endpoints (system df, prunes) the proxy denies for agents.
package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// dockerClient talks HTTP over the inner unix socket. Timeout is 0 on the
// client on purpose: every call carries its own per-request deadline (fast
// ones a few seconds, prunes minutes), set through the context.
type dockerClient struct {
	http *http.Client
}

func newDockerClient(socket string) *dockerClient {
	return &dockerClient{http: &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			DisableCompression: true,
		},
	}}
}

// usage is the disk usage part of GET /system/df, reduced to what the UI
// shows. Sizes are in bytes.
type usage struct {
	ImageBytes     int64
	ContainerBytes int64
	VolumeBytes    int64
	ImageCount     int
	ContainerCount int
	VolumeCount    int
}

// dockerStatus is what the status card shows, gathered from the inner socket.
type dockerStatus struct {
	Up         bool
	Containers int
	Images     int
	Usage      usage
}

// status probes dockerd and collects counts and disk usage. Every failure
// degrades to a zero value — the UI shows "not responding" rather than an
// error, and polls again.
func (c *dockerClient) status(ctx context.Context) dockerStatus {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var st dockerStatus
	st.Up = c.ping(ctx)
	if !st.Up {
		return st
	}

	var containers []json.RawMessage
	if err := c.getJSON(ctx, "/containers/json?all=1", &containers); err == nil {
		st.Containers = len(containers)
	}
	var images []json.RawMessage
	if err := c.getJSON(ctx, "/images/json", &images); err == nil {
		st.Images = len(images)
	}
	st.Usage = c.diskUsage(ctx)
	return st
}

type dfImage struct {
	Size int64 `json:"Size"`
}

type dfContainer struct {
	SizeRootFs int64 `json:"SizeRootFs"`
}

type dfVolume struct {
	UsageData *struct {
		Size int64 `json:"Size"`
	} `json:"UsageData"`
}

type systemDF struct {
	LayersSize int64         `json:"LayersSize"`
	Images     []dfImage     `json:"Images"`
	Containers []dfContainer `json:"Containers"`
	Volumes    []dfVolume    `json:"Volumes"`
}

// diskUsage fetches /system/df and reduces it to the sizes the UI displays.
// (The Docker API serves /system/df via GET, not POST; noted for PLAN §11.)
func (c *dockerClient) diskUsage(ctx context.Context) usage {
	var df systemDF
	if err := c.getJSON(ctx, "/system/df", &df); err != nil {
		return usage{}
	}
	var u usage
	for _, im := range df.Images {
		u.ImageBytes += im.Size
	}
	u.ImageCount = len(df.Images)
	for _, cn := range df.Containers {
		u.ContainerBytes += cn.SizeRootFs
	}
	u.ContainerCount = len(df.Containers)
	for _, v := range df.Volumes {
		if v.UsageData != nil {
			u.VolumeBytes += v.UsageData.Size
		}
	}
	u.VolumeCount = len(df.Volumes)
	return u
}

type containerPruneResp struct {
	ContainersDeleted int   `json:"ContainersDeleted"`
	SpaceReclaimed    int64 `json:"SpaceReclaimed"`
}

type imagePruneResp struct {
	ImagesDeleted  []json.RawMessage `json:"ImagesDeleted"`
	SpaceReclaimed int64             `json:"SpaceReclaimed"`
}

type volumePruneResp struct {
	VolumesDeleted []json.RawMessage `json:"VolumesDeleted"`
	SpaceReclaimed int64             `json:"SpaceReclaimed"`
}

type networkPruneResp struct {
	NetworksDeleted []string `json:"NetworksDeleted"`
}

// pruneResult is the raw outcome of the four prune calls.
type pruneResult struct {
	ContainersDeleted int
	NetworksDeleted   int
	ImagesDeleted     int
	VolumesDeleted    int
	ContainerBytes    int64
	ImageBytes        int64
	VolumeBytes       int64
}

// prune removes everything inside the sandbox — what the owner's "clean"
// promises. `docker system prune` alone leaves running containers (and the
// images and volumes they use) in place, so every container is force-removed
// first; then containers, networks, all unused images (dangling=false) and
// volumes are pruned. Long deadline: cleaning a well-used sandbox takes a
// while.
func (c *dockerClient) prune(ctx context.Context) (*pruneResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	var res pruneResult

	var all []struct{ ID string }
	if err := c.getJSON(ctx, "/containers/json?all=1", &all); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	for _, ct := range all {
		if err := c.delete(ctx, "/containers/"+url.PathEscape(ct.ID)+"?force=1&v=1"); err != nil {
			return nil, fmt.Errorf("remove container %s: %w", ct.ID, err)
		}
		res.ContainersDeleted++
	}

	var cp containerPruneResp
	if err := c.postJSON(ctx, "/containers/prune", &cp); err != nil {
		return nil, fmt.Errorf("containers/prune: %w", err)
	}
	res.ContainersDeleted += cp.ContainersDeleted
	res.ContainerBytes = cp.SpaceReclaimed

	var np networkPruneResp
	if err := c.postJSON(ctx, "/networks/prune", &np); err != nil {
		return nil, fmt.Errorf("networks/prune: %w", err)
	}
	res.NetworksDeleted = len(np.NetworksDeleted)

	// Like prune -a: remove all unused images, not only dangling ones.
	var ip imagePruneResp
	if err := c.postJSON(ctx,
		"/images/prune?filters="+url.QueryEscape(`{"dangling":["false"]}`), &ip); err != nil {
		return nil, fmt.Errorf("images/prune: %w", err)
	}
	res.ImagesDeleted = len(ip.ImagesDeleted)
	res.ImageBytes = ip.SpaceReclaimed

	var vp volumePruneResp
	if err := c.postJSON(ctx, "/volumes/prune", &vp); err != nil {
		return nil, fmt.Errorf("volumes/prune: %w", err)
	}
	res.VolumesDeleted = len(vp.VolumesDeleted)
	res.VolumeBytes = vp.SpaceReclaimed

	return &res, nil
}

// --- plumbing ---

func (c *dockerClient) ping(ctx context.Context) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return false
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (c *dockerClient) getJSON(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(v)
}

// delete issues a DELETE; 404 counts as done (already gone).
func (c *dockerClient) delete(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("DELETE %s: status %d: %s", path, resp.StatusCode, body)
	}
	return nil
}

func (c *dockerClient) postJSON(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("POST %s: status %d: %s", path, resp.StatusCode, body)
	}
	if v == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(v)
}
