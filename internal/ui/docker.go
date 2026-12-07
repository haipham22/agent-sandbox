// docker.go is the UI's small client for the inner dockerd unix socket. The
// UI is the owner's local page, so it bypasses the policy proxy and may call
// management endpoints (system df, prunes) the proxy denies for agents.
package ui

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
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

// --- containers (the owner's Containers section) ---

// dockerContainer is one row of GET /containers/json, reduced to what the
// Containers section shows.
type dockerContainer struct {
	ID      string       `json:"Id"`
	Names   []string     `json:"Names"` // each entry carries a leading "/"
	Image   string       `json:"Image"`
	State   string       `json:"State"`  // created|running|paused|restarting|exited|dead
	Status  string       `json:"Status"` // dockerd's own one-liner, e.g. "Up 3 minutes"
	Created int64        `json:"Created"`
	Ports   []dockerPort `json:"Ports"`
}

type dockerPort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

// listContainers returns every container of the inner daemon, running or not.
func (c *dockerClient) listContainers(ctx context.Context) ([]dockerContainer, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var out []dockerContainer
	if err := c.getJSON(ctx, "/containers/json?all=1", &out); err != nil {
		return nil, err
	}
	return out, nil
}

// containerLogs fetches the last tail lines of a container's stdout+stderr.
// The body is capped at 1 MiB; truncated reports that the cap cut it short.
// Stopped containers log too — docker keeps their logs until removal.
func (c *dockerClient) containerLogs(ctx context.Context, id string, tail int) (text string, truncated bool, gone bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	path := "/containers/" + url.PathEscape(id) + "/logs?stdout=1&stderr=1&tail=" + strconv.Itoa(tail)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return "", false, false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", false, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", false, true, nil // the container was removed meanwhile
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", false, false, fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, body)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", false, false, err
	}
	return demuxLogFrames(raw), len(raw) == 1<<20, false, nil
}

// demuxLogFrames unwraps Docker's 8-byte stream frames ([type, 0, 0, 0, len
// BE]) into plain text, same as the MCP path. A TTY container writes raw
// bytes with no frames — anything that does not look like a frame header
// passes through unchanged, and a body cut mid-frame by the read cap keeps
// its trailing bytes.
func demuxLogFrames(b []byte) string {
	if len(b) < 8 || b[0] > 2 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return string(b)
	}
	var out bytes.Buffer
	for len(b) >= 8 {
		n := int(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if n > len(b) { // truncated mid-frame by the 1 MiB cap
			out.Write(b)
			break
		}
		out.Write(b[:n])
		b = b[n:]
	}
	return out.String()
}

// dockerStats is one sample of GET /containers/{id}/stats?stream=false,
// reduced to the CPU and memory fields the section shows.
type dockerStats struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     uint64 `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64 `json:"usage"`
		Limit uint64 `json:"limit"`
		Stats struct {
			InactiveFile uint64 `json:"inactive_file"` // cgroup v2
			Cache        uint64 `json:"cache"`         // cgroup v1
		} `json:"stats"`
	} `json:"memory_stats"`
}

func (c *dockerClient) containerStats(ctx context.Context, id string) (s *dockerStats, gone bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	path := "/containers/" + url.PathEscape(id) + "/stats?stream=false"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, false, fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, body)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&s); err != nil {
		return nil, false, err
	}
	return s, false, nil
}

// containerAction stops, starts or restarts a container. Docker answers 304
// when the container is already in the wanted state; gone reports the 404
// (the container does not exist — the message must not look like a success).
func (c *dockerClient) containerAction(ctx context.Context, id, action string) (gone bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := "/containers/" + url.PathEscape(id) + "/" + action
	if action == "stop" || action == "restart" {
		path += "?t=10"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+path, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotModified:
		return false, nil
	case resp.StatusCode == http.StatusNotFound:
		return true, nil
	case resp.StatusCode >= 300:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, fmt.Errorf("POST %s: status %d: %s", path, resp.StatusCode, body)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return false, nil
}

// removeContainer force-removes a container and its anonymous volumes;
// gone reports the 404 (nothing there anymore).
func (c *dockerClient) removeContainer(ctx context.Context, id string) (gone bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := "/containers/" + url.PathEscape(id) + "?force=1&v=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://docker"+path, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, fmt.Errorf("DELETE %s: status %d: %s", path, resp.StatusCode, body)
	}
	return resp.StatusCode == http.StatusNotFound, nil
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
