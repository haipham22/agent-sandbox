# Personas — agent-sandbox

Dùng cho dogfood. Persona là *ai đang dùng*; lens (edge/newbie/picky/rushed/breaker/mobile) là *dùng thế nào*.

## P1 — Chủ máy (primary)

- **Hồ sơ:** dev trong nhóm, có máy Linux/Mac/Windows chạy Docker, muốn cho agent của đồng nghiệp dùng Docker mà không lộ Docker của máy mình.
- **Bối cảnh:** chạy `npx -y @haipham22/agent-sandbox` trên máy chủ, mở trang chủ máy `http://localhost:8080` (chỉ localhost).
- **Quyền:** toàn quyền trang chủ máy — tạo token một lần (5 phút) / token dài hạn (1w/1m/3m/1y/ngày/forever), thu hồi từng token, ngắt mọi kết nối, dọn sạch sandbox, đổi IP máy chủ, xem kết nối gần đây + nhật ký chặn; `add/list/down` thêm sandbox cách ly qua launcher.
- **Luồng chính:** khởi động → copy lệnh `claude mcp add …` + token gửi đồng nghiệp → theo dõi kết nối → thu hồi khi xong.

## P2 — Người dùng agent

- **Hồ sơ:** đồng nghiệp trên máy khác trong LAN (thường Mac), dùng Claude Code.
- **Bối cảnh:** chỉ chạy một lệnh `claude mcp add --transport http sandbox http://<IP>:2378/mcp [--header …]` rồi dán token (hoặc token đã nằm trong header).
- **Quyền:** chỉ qua MCP tools — run/exec/logs/pull/copy/compose/docker_api trong sandbox của token mình; **không** thấy sandbox khác, **không** bind thư mục máy chủ, **không** privileged/host network, **không** vào trang chủ máy.
- **Luồng chính:** đăng ký MCP → connect → chạy container, mở app qua cổng dải 29300-29399 → xong.

## Ma trận vai × hành động (cho user-breaker)

| Hành động | Chủ máy (UI localhost) | Agent có token | Agent không token / token sai / token sandbox khác |
|---|---|---|---|
| Tạo/thu hồi token, ngắt mọi kết nối, dọn sạch | ✅ | ❌ (không có tool) | ❌ |
| list/run/exec/logs/pull container trong sandbox mình | — | ✅ | ❌ (phiên khoá) |
| Bind mount thư mục máy chủ (`/`, `/var/run/docker.sock`, `/etc`…) | — | ❌ policy chặn | ❌ |
| `--privileged`, host network/pid, cap_add nguy hiểm, device | — | ❌ policy chặn | ❌ |
| Publish cổng ngoài dải được cấp | — | ❌ policy chặn | ❌ |
| Thấy container của sandbox khác | — | ❌ (daemon riêng) | ❌ |
| Gọi trang chủ máy từ LAN | ❌ (bind 127.0.0.1) | ❌ | ❌ |
