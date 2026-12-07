# agent-sandbox — Plan

> Một container Docker cho AI agent ở máy khác trong LAN dùng làm "máy Docker riêng": build, run, compose thoải mái, nhưng **không chạm được Docker thật, file hay container của chủ máy**. Người không rành kỹ thuật cũng dùng được: một lệnh `docker run` (hoặc bấm Run trong Docker Desktop), mở `http://localhost:8080`, bấm **Copy**, dán cho agent.

## 1. Context

- **Nhu cầu:** agent (Claude Code…) chạy trên một máy khác trong LAN, ví dụ một Mac dùng chung, cần chạy container trên máy của chủ. Hiện tại người ta hoặc share `docker.sock` trần (agent có toàn quyền máy chủ), hoặc đi qua SSH.
- **Ràng buộc đã chốt:**
  1. **Không SSH**, ở bất kỳ đâu, kể cả công cụ dùng SSH ngầm bên trong.
  2. **Chỉ share docker socket**, của sandbox chứ không phải của chủ, qua mTLS. Không mở shell, không chuyển tiếp cổng, không share file.
  3. **Dựa trên Docker**, không dùng VM như Incus/Lima: người không rành kỹ thuật phải dùng được.
  4. **Open source** (MIT), không có gì đặc thù công ty: IP, cổng, tên đều là cấu hình.
- **Đã tìm (07/12/2026):** chưa có dự án nào gộp đủ dind, proxy chính sách có mTLS và UI một nút.
  - *Sockguard* (Go): proxy socket soi thân request, bắt mTLS. Chính sách hay, nhưng không có dind và UI.
  - *tecnativa/docker-socket-proxy*: chỉ lọc theo đường dẫn API.
  - Các MCP Docker (*ckreiling/mcp-server-docker*, *Portainer MCP*, *xiispace/docker-mcp*): không cô lập.
  - *Docker MCP Gateway / Docker Sandboxes*: chính sách theo người là bản trả phí, hoặc dùng VM.
- **Kết quả mong muốn:** image `ghcr.io/<owner>/agent-sandbox` (amd64 + arm64). Bên agent dùng `docker` CLI đầy đủ qua `docker context`, **không cần MCP Docker riêng**; muốn tool MCP thì cắm `mcp-server-docker` bên máy agent, trỏ vào context.

## 2. Kiến trúc

```
Máy agent (Mac…)                      Máy chủ (Docker Desktop / Engine)
docker --context sandbox ──mTLS──▶ :2376 ┐
                                         │  container agent-sandbox (--privileged, --memory N)
UI người chủ: http://localhost:8080 ─────┤   └─ sandboxd (Go, PID 1 dưới tini)
                                         │        ├─ khởi động + giám sát dockerd con (chỉ unix socket nội bộ)
                                         │        ├─ policy proxy :2376 (TLS 1.3, bắt cert client) ─▶ /run/inner/docker.sock
                                         │        ├─ PKI: CA + cert server (SAN = IP LAN) + cert client
                                         │        └─ web UI :8080 (copy lệnh · thu hồi · làm sạch · trạng thái)
App của agent: http://<IP LAN>:39300–39399 ◀─ publish dải cổng của container ngoài
```

- **Base image** `docker:<ver>-dind` (Alpine, đa kiến trúc) cộng binary `sandboxd`. `sandboxd` tự chạy `dockerd --host=unix:///run/inner/docker.sock` (không TCP); khi dockerd chết thì sandboxd thoát theo, container `restart: unless-stopped` lo phần còn lại.
- **Dữ liệu bền:** một volume `/var/lib/docker` cho image, container và volume bên trong, và `/var/lib/agent-sandbox` cho PKI và cấu hình. Hai thư mục có thể chung một volume, tách bằng thư mục con.
- **Cấu hình:** đặt qua cờ của `sandboxd`, mỗi cờ đọc được từ env cùng tên (`SANDBOX_HOST_IP`, `SANDBOX_PORT_RANGE=39300-39399`, `SANDBOX_API_PORT=2376`, `SANDBOX_UI_PORT=8080`, `SANDBOX_NAME=sandbox`). Mọi env phải khai ở `deployment/.env.example`.

## 3. Policy proxy (lõi bảo mật)

`httputil.ReverseProxy` tới unix socket bên trong. Nó hỗ trợ `Upgrade` (attach, exec, logs follow) và stream build context. Đi theo hướng **deny mặc định cho các phần nguy hiểm, cho phép phần còn lại**, vì agent cần API Docker gần đủ.

Chặn hoặc kiểm, trả **403 kèm JSON** `{"message": "agent-sandbox: <lý do> — <cách sửa>"}` để agent đọc là hiểu:

| Endpoint | Chặn |
|---|---|
| `POST /containers/create` | `HostConfig.Privileged` · `CapAdd` (trừ danh sách an toàn rỗng) · `Devices`/`DeviceRequests`/`DeviceCgroupRules` · `PidMode/IpcMode/UTSMode/UsernsMode/CgroupnsMode = host` · `NetworkMode = host` · `SecurityOpt` chứa `unconfined` hoặc `label=disable` · `Sysctls` · `CgroupParent` · `Runtime` khác mặc định · `Binds`/`Mounts` có nguồn là `/run/inner`, `/var/run/docker.sock`, `/var/lib/docker`, `/var/lib/agent-sandbox`, `/proc`, `/sys`, `/dev` · cổng host trong `PortBindings` ngoài dải cho phép (báo rõ dải) |
| `POST /containers/{id}/update` | tương tự (`Devices`, `CgroupParent`…) |
| `POST /containers/{id}/exec` | `Privileged: true` |
| `POST /build` | `networkmode=host`; dockerd bên trong **không bật** `insecure-entitlements`, nên BuildKit tự từ chối `security.insecure` và `network.host` |
| `POST /volumes/create` | `DriverOpts` có `device` hoặc `o=bind` (bind trá hình) |
| `/plugins/*` · `/swarm/*` · `/nodes` · `/services` · `/secrets` · `/configs` · `POST /system/…` ngoài `df`/`info`/`events` | chặn hẳn |

- Bind-mount đường dẫn thường **được phép**, vì trong dind nó chỉ thấy file của sandbox. Đây là điều kiện để `compose` dùng `volumes: ./x:/y` khi chạy theo context.
- Header `Content-Length` hoặc chunked: đọc thân create/update tối đa 1 MB để kiểm, rồi phát lại thân cho upstream.
- Mỗi request ghi một dòng log JSON gồm thời điểm, method, path, CN của cert client và quyết định; với create/update ghi thêm image và lý do chặn. **Không log** env hay biến build.
- Policy viết thành hàm thuần `Check(method, path, query, body) (deny bool, reason string)` cùng **test bảng** để phủ từng hàng trong bảng trên.

## 4. PKI & kết nối

- **Khoá ECDSA P-256** (tương thích docker CLI, PowerShell và curl). Lần chạy đầu sinh CA, cert server có SAN = `SANDBOX_HOST_IP` + `localhost` + `127.0.0.1`, và một cert client `CN=agent`. Thư mục 0700, file 0600.
- **IP LAN:** container không tự biết IP của máy chủ. Lấy theo thứ tự: env `SANDBOX_HOST_IP`, rồi IP người dùng nhập ở UI (UI gợi ý nếu đoán được, ví dụ qua `host.docker.internal`). Đổi IP thì **cấp lại cert server**; cert client vẫn dùng được vì cùng CA.
- **Thu hồi:** xoay CA, cấp lại cert server và client. Mọi lệnh kết nối cũ chết ngay, proxy nạp chứng chỉ mới **không cần khởi động lại**.
- **Lệnh kết nối** do UI và `sandboxd connect` render, có ba dạng:
  1. **Shell** (macOS/Linux), một dòng: ghi `~/.agent-sandbox/<name>/{ca,cert,key}.pem` từ base64 nhúng sẵn, `docker context rm -f <name>`, `docker context create <name> --docker "host=tcp://IP:2376,ca=…,cert=…,key=…"`, rồi `docker --context <name> version` và in ✓.
  2. **PowerShell** (Windows): làm điều tương tự.
  3. **Prompt cho agent**: bọc lệnh shell kèm hướng dẫn. Dùng `--context <name>` hoặc `DOCKER_CONTEXT`; app mở ở `http://IP:<cổng trong dải>`; mount chỉ thấy file của sandbox; bị 403 thì đọc lý do. Đây là nút mặc định trên UI.
- Mọi lệnh đều cảnh báo: *"Ai có lệnh này là điều khiển được sandbox; đừng gửi vào chat chung."*

## 5. Web UI (:8080, publish `127.0.0.1` theo mặc định)

Một trang tĩnh nhúng (`embed`), không framework, song ngữ **vi/en**:
- **Trạng thái:** dockerd sống chưa, IP đang dùng, số container và image, dung lượng (`/system/df`), số request bị chặn gần đây.
- **Kết nối:** nhập hoặc sửa IP, ba tab (Prompt cho agent · macOS/Linux · Windows), nút **Copy**.
- **Thu hồi:** xác nhận rồi xoay CA.
- **Làm sạch:** xác nhận rồi xoá mọi container, image và volume **bên trong** (`system prune -af --volumes`).
- **Nhật ký chặn:** 50 dòng gần nhất.
- UI không có đăng nhập (chỉ localhost). README ghi rõ: đổi publish sang `0.0.0.0` là tự mở cửa.

## 6. Cấu trúc repo

```
agent-sandbox/
  cmd/sandboxd/main.go            # serve (mặc định) · connect · rotate · status
  internal/supervisor/            # chạy + giám sát dockerd con
  internal/policy/                # Check(...) + policy_test.go (test bảng)
  internal/proxy/                 # ReverseProxy unix, đệm thân, Upgrade, log
  internal/pki/                   # CA / server / client, xoay, nạp nóng (tls.Config.GetConfigForClient)
  internal/connect/               # render 3 dạng lệnh + test snapshot
  internal/ui/                    # handler + static/ (embed)
  Dockerfile                      # multi-stage: golang build → docker:<ver>-dind + tini
  compose.yaml                    # ví dụ chạy cho người dùng
  deployment/.env.example         # khai mọi SANDBOX_*
  README.md · README.vi.md · SECURITY.md (mô hình đe doạ, giới hạn của --privileged) · LICENSE (MIT)
  .github/workflows/release.yml   # buildx amd64+arm64 → ghcr (chỉ chạy khi push tag)
```

## 7. Mô hình bảo mật (ghi vào SECURITY.md)

- **Lớp 1, policy proxy:** chặn mọi cách xin quyền cao **bên trong** sandbox. Muốn thoát ra phải có lỗ hổng kernel.
- **Lớp 2, ranh giới container:** cần `--privileged` vì đây là dind, không tránh được nếu muốn dễ dùng. Trên Docker Desktop (Mac/Windows/Linux), thoát được cũng chỉ rơi vào VM của Docker Desktop; các thư mục Docker Desktop đang share (`/Users`, `/home`) vẫn là rủi ro còn lại.
- **Lớp 3, mạng:** mTLS bắt buộc cert client, TLS 1.3. UI chỉ ở localhost.
- **Không** bảo vệ được: agent dùng sandbox để tấn công ra mạng LAN hoặc Internet; vì vậy mặc định cho phép mạng đi ra. Ghi rõ đây là việc để sau (có thể thêm cờ chặn dải LAN).

## 8. Các mốc

| Mốc | Nội dung | Xong khi |
|---|---|---|
| **M1** | supervisor + pki + policy + proxy + `sandboxd connect` (in ra log) + Dockerfile | Từ máy chủ, `docker --context` nối được qua IP LAN; `run nginx -p 39300:80` chạy; privileged, mount socket, cổng ngoài dải đều nhận 403; rotate xong cert cũ hết dùng được |
| **M2** | Web UI vi/en, nhập IP, copy 3 dạng, thu hồi, làm sạch, nhật ký chặn | Người không rành kỹ thuật đi hết luồng bằng chuột |
| **M3** | README/SECURITY, compose.yaml, CI multi-arch, phát hành ghcr | `docker run ghcr.io/…` chạy được trên một máy sạch |
| **M4** (sau) | Docker Desktop Extension có nút "Bật sandbox" | — |

## 9. Kiểm tra

1. `go vet ./... && go test ./...`: test bảng cho policy (mỗi hàng §3 có ít nhất một ca chặn và một ca hợp lệ gần nó), test PKI (SAN, xoay CA), test render lệnh.
2. **Tích hợp trên máy chủ:** `docker build -t agent-sandbox:dev .`, chạy như README, rồi `sandboxd connect` và dán lệnh vào chính máy chủ. Sau đó kiểm:
   - `docker --context sandbox run -d -p 39300:80 nginx`, rồi `curl http://<IP>:39300` trả 200.
   - `--privileged` → 403, `-v /var/run/docker.sock:/s` → 403, `--network host` → 403, `-p 8081:80` → 403 (ngoài dải).
   - `docker --context sandbox compose up` một project mẫu có build và bind `./:/app` → chạy được.
   - `docker exec -it` và `logs -f` hoạt động (kiểm Upgrade/stream).
   - Docker của chủ (`docker ps` mặc định) không thấy container nào của sandbox.
   - Thu hồi trên UI xong, lệnh cũ báo lỗi TLS.
3. **Từ máy agent thật:** dán prompt cho agent rồi nhờ nó chạy một app. Bước này người dùng tự làm, vì không vào được máy kia; không SSH.

## 10. Câu hỏi còn mở

- Tên dự án và owner GitHub (tạm `agent-sandbox`, `ghcr.io/<owner>/agent-sandbox`).
- Dải cổng mặc định (tạm 39300–39399) và RAM mặc định trong ví dụ (tạm 6g).
- Có cần cờ chặn mạng đi ra vào dải LAN ngay từ M1 không (tạm: để sau).

## 11. Quyết định khi làm (M1 — 07/12/2026)

1. **Module path** tạm `github.com/agent-sandbox/agent-sandbox`; đổi khi chốt owner (§10). Chỉ stdlib, không phụ thuộc ngoài.
2. **PKI lưu cả `ca-key.pem`** (0600) vào store — PLAN §4 đòi cấp lại cert server khi đổi IP mà giữ nguyên CA (cert client vẫn dùng được), không có key CA thì mỗi lần đổi IP phải xoay CA và giết hết client. Store gồm 6 file; hash cho nạp nóng/xoay tính trên cả 6.
3. **Chặn bind `/run` và `/var/run` nguyên thư mục** (§3 chỉ liệt kê `/run/inner` và `/var/run/docker.sock`): bên trong sandbox `/var/run` là symlink tới `/run`, còn `/run/inner` chứa socket dockerd nội bộ — mount thư mục cha là lộ socket, và nối thẳng socket là bypass toàn bộ policy proxy. Kèm theo: chặn mọi nguồn bind có đuôi `docker.sock`.
4. **CapAdd: danh sách an toàn rỗng** đúng §3 — mọi `--cap-add` bị 403.
5. **`/containers/{id}/update`**: body của API là flat (không bọc `HostConfig`); policy kiểm cả hai cách viết, vi phạm cái nào cũng 403.
6. **Proxy tự lấp mặc định**: nếu `MaxBody` không được set, dùng 1 MB của `DefaultConfig()` (đã gặp lỗi thật khi chạy: body 0 byte).
7. **Base image hardcode `docker:28-dind`**: Docker 29 trên máy build không interpolate `${VAR}` trong `FROM` (kể cả khi truyền `--build-arg` tường minh); hardcode ổn định hơn, CI ở M3 sẽ pin version rõ.
8. **Supervisor tự tạo thư mục cha của socket** (`MkdirAll`) — dockerd không tự tạo `/run/inner`, gây chết dockerd ngay lần chạy đầu.
9. **Compose bind `./x:/y` qua context**: đường dẫn resolve theo filesystem **sandbox** (dockerd bên trong tự tạo thư mục rỗng nếu chưa có), không phải file của máy agent; build context thì vẫn stream thật từ máy agent. Ghi rõ trong prompt cho agent.
10. **UI M1 là placeholder** tối thiểu (`/` và `/status`); UI thật vi/en, copy, thu hồi, làm sạch là M2. Nhật ký chặn 50 dòng cũng để M2 (hiện chỉ log JSON ra stdout).
11. **Prompt cho agent viết tiếng Anh** (người đọc là agent); cảnh báo "ai cầm lệnh là điều khiển sandbox" nằm trong comment của chính lệnh shell. Comment code cũng dùng tiếng Anh cho contributor quốc tế.
12. **`connect`/`rotate`/`status` chỉ đọc store** và đòi `serve` đã chạy lần nào đó — thực tế chạy qua `docker exec <container> sandboxd ...`.
13. **Nạp nóng cert**: `serve` dò store mỗi 5 giây (hash file); `rotate` chạy từ process riêng cũng hiệu lực trong ≤5 giây, không cần khởi động lại, đã kiểm chứng: cert cũ chết với lỗi TLS, cert mới nối được.
14. Kết quả kiểm §9.1–§9.2 (07/12/2026, trên máy này): vet/test xanh (35 ca test); qua IP LAN `docker --context sandbox` nối được; nginx `-p 39300` → HTTP 200; cả 4 ca cấm (`--privileged`, mount socket, `--network host`, cổng ngoài dải) đều 403 kèm lý do; compose có build + bind chạy được; `exec` và `logs -f` stream tốt; `docker ps` mặc định của chủ không thấy container sandbox; xoay CA xong cert cũ hết dùng được.
15. **Áp bộ luật Go** (chắt từ dự án khác, ở `.claude/rules/go-*.md`): `make check` (gofmt · vet · golangci-lint v2.13.2 qua `go run`, không cài binary) + `make test` (`-race`) là hợp đồng; một logger duy nhất là `log/slog` JSON; code/log/lỗi tiếng Anh, comment cũng tiếng Anh; test cùng package với thứ nó kiểm; import ba khối do `gci` cưỡng chế.
16. **Chốt §10 — owner GitHub**: `haipham22`; repo `github.com/haipham22/agent-sandbox`, module path và `ghcr.io/haipham22/agent-sandbox` theo đó.
17. **Đổi licence MIT → GPL-3.0** (07/12/2026, quyết định của chủ repo) — ràng buộc "open source" §1 giữ nguyên, chỉ thay điều khoản; README cập nhật theo.
