---
paths: ["**/*.go", "**/go.mod", "**/Makefile"]
---

# Go — forbidden patterns

| Cấm | Thay bằng |
|---|---|
| Bỏ `err` bằng `_` | Xử lý hoặc bọc `fmt.Errorf("start dockerd: %w", err)` |
| `panic` trong luồng request | Trả lỗi lên cho caller; `panic` chỉ cho bug lập trình thật (invariant) ở biên init |
| `fmt.Print*` ra log nghiệp vụ, `log` chuẩn, slog, hoặc nhiều logger trong một repo | Một logger duy nhất: zap (`newLogger`, định dạng JSON kiểu slog), tiêm qua `Options.Logger` (`go-logging-http.md`); `fmt.Print` chỉ cho output lệnh CLI có chủ đích (`sandboxd connect`) |
| Thêm dependency mà không soi cả cây | `go mod tidy` rồi `go list -deps ./... \| grep -i ssh` phải rỗng — dự án cấm SSH kể cả gián tiếp |
| Gọi ra ngoài không `context` / không timeout | `context.WithTimeout` cho mọi kết nối mạng, kể cả unix socket |
| Biến toàn cục cho config/state | Truyền qua struct config từ `main` |
| Sửa tay mã sinh | Sửa nguồn sinh ra nó (template, generator) rồi chạy lại generator |
