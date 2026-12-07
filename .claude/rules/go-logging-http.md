---
paths: ["**/*.go"]
---

# Go — log, client ra ngoài

**Một logger duy nhất:** zap (`*zap.SugaredLogger`), init một lần trong `main` (`newLogger` trong `cmd/sandboxd`) với **định dạng JSON của log/slog**: key `time` (RFC3339Nano), `level` (`DEBUG`/`INFO`/`WARN`/`ERROR`), `msg`, rồi các field; không `caller`. Dòng log tự ghi (access log của proxy) cũng giữ đúng shape này. Package khác nhận logger qua `Options.Logger` (nil → `zap.NewNop().Sugar()`), không gọi `govern/log.Default()`/`SetDefault` ngoài `main`, không package `logx`, không `log` chuẩn, không slog, **không `fmt.Print*`** làm log. Vòng đời service đi qua `github.com/haipham22/govern/graceful` (`Manager`: mỗi `Go` phải tự dừng khi `ctx.Done()`).

**Phủ mọi lớp** (main → supervisor → proxy → pki), đủ level:

| Level | Dùng cho |
|---|---|
| Debug | Luồng đi, từng bước khởi động |
| Info | Sự kiện vòng đời (dockerd ready, listener mở, cert reload), một dòng/request của proxy |
| Warn | Suy giảm, best-effort hỏng, retry |
| Error | Thất bại hệ thống (dockerd chết, store hỏng) |

`info` phải còn đọc được câu chuyện vận hành; message tiếng Anh; **không log secret, token, key, private key, env vars nhạy cảm** — log lý do chặn policy thì được, log env của request thì không.

**Client ra ngoài** (unix socket nội bộ, API bên ngoài): luôn qua `context` có timeout; giới hạn đọc thân request trước khi xử lý (mẫu: `io.LimitReader` theo `MaxBody`); stream lớn (build context, logs -f) phải chảy qua chứ không đệm cả vào RAM; ghi một dòng log JSON cho mỗi request vào proxy (thời điểm, method, path, CN, quyết định).
