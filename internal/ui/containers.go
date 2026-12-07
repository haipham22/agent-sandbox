// containers.go serves the owner's Containers section: list, logs, resource
// stats and lifecycle actions (stop/start/restart/remove) against the inner
// dockerd. This is the owner's trusted path — it bypasses the policy proxy
// on purpose, unlike the agent-facing MCP tools.
package ui

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// containerIDPattern matches Docker's container name/ID charset: alnum start,
// then alnum, dot, underscore or dash — no slashes, at most 128 bytes. The
// section's own URLs always carry the full 64-hex ID, never a name.
var containerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// containerActionNames are the lifecycle actions the page may request;
// actionDoneKey maps each to its i18n message ({name} = short container id).
var containerActionNames = map[string]bool{"stop": true, "start": true, "restart": true}

var actionDoneKey = map[string]string{
	"stop":    "containers.stopped",
	"start":   "containers.started",
	"restart": "containers.restarted",
}

// containerRow is one container in the section list.
type containerRow struct {
	ID      string
	Name    string
	Image   string
	State   string
	Status  string // dockerd's own one-liner, deliberately not translated
	Created string
	Ports   string
	Running bool
}

type containersView struct {
	Up   bool
	Rows []containerRow
}

type containerLogsView struct {
	Text      string
	Truncated bool
}

type containerStatsView struct {
	CPU      string
	MemUsed  string
	MemLimit string
	MemPct   string
}

// containers renders the polled list fragment. A dead dockerd renders the
// down state inside the fragment itself: the poll swaps the whole section
// body, so a JSON error would leave the owner staring at a stale list.
func (h *handler) containers(w http.ResponseWriter, r *http.Request) {
	all, err := h.docker.listContainers(r.Context())
	view := containersView{Up: err == nil}
	if err == nil {
		view.Rows = containerRows(all)
	}
	h.render(w, http.StatusOK, "containers", view)
}

// containerRows converts dockerd's list into view rows: running first, then
// by name; the leading "/" of Docker's Names entries is display noise.
func containerRows(all []dockerContainer) []containerRow {
	rows := make([]containerRow, 0, len(all))
	for _, ct := range all {
		name := ""
		if len(ct.Names) > 0 {
			name = strings.TrimPrefix(ct.Names[0], "/")
		}
		var ports []string
		for _, p := range ct.Ports {
			if p.PublicPort == 0 {
				continue // exposed only, not published
			}
			ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", p.IP, p.PublicPort, p.PrivatePort, p.Type))
			if len(ports) == 4 {
				break
			}
		}
		rows = append(rows, containerRow{
			ID:      ct.ID,
			Name:    name,
			Image:   ct.Image,
			State:   ct.State,
			Status:  ct.Status,
			Created: rfc3339(time.Unix(ct.Created, 0)),
			Ports:   strings.Join(ports, " "),
			Running: ct.State == "running",
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Running != rows[j].Running {
			return rows[i].Running
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

// containerAction performs one lifecycle action. The response is the shared
// out-of-band shape: a message span plus a refreshed status card, and the
// HX-Trigger header makes the Containers list re-poll itself.
func (h *handler) containerAction(w http.ResponseWriter, r *http.Request) {
	id, action, ok := h.containerPath(w, r)
	if !ok {
		return
	}
	if !containerActionNames[action] {
		fail(w, http.StatusNotFound, "unknown container action")
		return
	}
	gone, err := h.docker.containerAction(r.Context(), id, action)
	if err != nil {
		h.opts.Logger.Warnw("container action failed", "id", id[:min(12, len(id))], "action", action, "error", err)
		fail(w, http.StatusBadGateway, "the inner Docker daemon refused the "+action+" — is it running?")
		return
	}
	key := actionDoneKey[action]
	if gone {
		key = "containers.gone" // nothing was acted on; do not fake success
	}
	h.opts.Logger.Infow("container action done", "id", id[:min(12, len(id))], "action", action, "gone", gone)
	w.Header().Set("HX-Trigger", `{"sandbox-refresh": true}`)
	h.render(w, http.StatusOK, "oobResponse", oobData{
		Msg:    msgView{Key: key, Name: h.containerDisplayName(r.Context(), id), Err: gone},
		Status: h.statusViewFor(),
	})
}

// containerRemove force-removes a container and its anonymous volumes.
func (h *handler) containerRemove(w http.ResponseWriter, r *http.Request) {
	if !h.containerPathOK(w, r.PathValue("id")) {
		return
	}
	id := r.PathValue("id")
	gone, err := h.docker.removeContainer(r.Context(), id)
	if err != nil {
		h.opts.Logger.Warnw("container remove failed", "id", id[:min(12, len(id))], "error", err)
		fail(w, http.StatusBadGateway, "the inner Docker daemon refused the removal — is it running?")
		return
	}
	key := "containers.removed"
	if gone {
		key = "containers.gone" // idempotent: nothing was there anymore
	}
	h.opts.Logger.Infow("container removed", "id", id[:min(12, len(id))], "gone", gone)
	w.Header().Set("HX-Trigger", `{"sandbox-refresh": true}`)
	h.render(w, http.StatusOK, "oobResponse", oobData{
		Msg:    msgView{Key: key, Name: h.containerDisplayName(r.Context(), id), Err: gone},
		Status: h.statusViewFor(),
	})
}

// containerLogs answers the lazy-loaded logs panel with the last tail lines.
func (h *handler) containerLogs(w http.ResponseWriter, r *http.Request) {
	if !h.containerPathOK(w, r.PathValue("id")) {
		return
	}
	tail, err := strconv.Atoi(r.URL.Query().Get("tail"))
	if err != nil || tail <= 0 {
		tail = 200
	}
	tail = min(tail, 500)
	text, truncated, gone, err := h.docker.containerLogs(r.Context(), r.PathValue("id"), tail)
	if err != nil {
		h.opts.Logger.Warnw("container logs failed", "id", r.PathValue("id")[:min(12, len(r.PathValue("id")))], "error", err)
		fail(w, http.StatusBadGateway, "cannot read the container logs — is the inner Docker daemon running?")
		return
	}
	if gone {
		h.render(w, http.StatusOK, "containerGone", nil)
		return
	}
	h.render(w, http.StatusOK, "containerLogs", containerLogsView{Text: text, Truncated: truncated})
}

// containerStats answers the lazy-loaded stats panel with one CPU/memory
// sample (the one-shot stats call).
func (h *handler) containerStats(w http.ResponseWriter, r *http.Request) {
	if !h.containerPathOK(w, r.PathValue("id")) {
		return
	}
	s, gone, err := h.docker.containerStats(r.Context(), r.PathValue("id"))
	if err != nil {
		h.opts.Logger.Warnw("container stats failed", "id", r.PathValue("id")[:min(12, len(r.PathValue("id")))], "error", err)
		fail(w, http.StatusBadGateway, "cannot read the container stats — is the inner Docker daemon running?")
		return
	}
	if gone {
		h.render(w, http.StatusOK, "containerGone", nil)
		return
	}
	h.render(w, http.StatusOK, "containerStats", statsViewFor(s))
}

// statsViewFor reduces one dockerd stats sample the way `docker stats`
// displays it: CPU% relative to the previous sample, memory without the
// page cache. An exited (or just-started) container has no previous sample,
// so the CPU cell stays empty like docker's own output.
func statsViewFor(s *dockerStats) containerStatsView {
	view := containerStatsView{CPU: "—"}
	cpus := s.CPUStats.OnlineCPUs
	if cpus == 0 {
		cpus = 1
	}
	cpuDelta := int64(s.CPUStats.CPUUsage.TotalUsage) - int64(s.PreCPUStats.CPUUsage.TotalUsage)
	sysDelta := int64(s.CPUStats.SystemCPUUsage) - int64(s.PreCPUStats.SystemCPUUsage)
	if sysDelta > 0 && cpuDelta >= 0 {
		view.CPU = strconv.FormatFloat(float64(cpuDelta)/float64(sysDelta)*float64(cpus)*100, 'f', 1, 64) + "%"
	}
	if s.MemoryStats.Limit == 0 {
		// A nested (docker-in-docker) daemon cannot read the memory cgroup:
		// the sample is all zeros. Show a dash rather than a fake 0 B.
		view.MemUsed = "—"
		view.MemLimit = "—"
		view.MemPct = "—"
		return view
	}
	cache := s.MemoryStats.Stats.InactiveFile
	if cache == 0 {
		cache = s.MemoryStats.Stats.Cache
	}
	used := s.MemoryStats.Usage
	if cache < used {
		used -= cache
	}
	view.MemUsed = fmtBytes(int64(used))
	view.MemLimit = fmtBytes(int64(s.MemoryStats.Limit))
	view.MemPct = strconv.FormatFloat(float64(used)/float64(s.MemoryStats.Limit)*100, 'f', 1, 64) + "%"
	return view
}

// containerPath validates the {id}/{action} path of a lifecycle request and
// answers 400 itself when the id is malformed.
func (h *handler) containerPath(w http.ResponseWriter, r *http.Request) (id, action string, ok bool) {
	id = r.PathValue("id")
	if !h.containerPathOK(w, id) {
		return "", "", false
	}
	return id, r.PathValue("action"), true
}

func (h *handler) containerPathOK(w http.ResponseWriter, id string) bool {
	if !containerIDPattern.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid container id")
		return false
	}
	return true
}

// shortID is the 12-char display form of a container id.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// containerDisplayName looks the container up by id for a friendlier
// message; the list may already have dropped it, in which case the short
// id stands in.
func (h *handler) containerDisplayName(ctx context.Context, id string) string {
	all, err := h.docker.listContainers(ctx)
	if err == nil {
		for _, ct := range all {
			if ct.ID == id && len(ct.Names) > 0 {
				return strings.TrimPrefix(ct.Names[0], "/")
			}
		}
	}
	return shortID(id)
}
