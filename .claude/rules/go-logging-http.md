---
paths: ["**/*.go"]
---

# Go — log, client ra ngoài

**Một logger duy nhất:** `log/slog` với handler JSON, init một lần trong `main` từ config. Repo khác gọi qua tham số/field, không `slog.SetDefault` lại chỗ khác, không package `logx`, không `log` chuẩn trừ `log.Fatalf` ở biên `main`, **không `fmt.Print*`** làm log.

**Phủ mọi lớp** (main → supervisor → proxy → pki), đủ level:

| Level | Dùng cho |
|---|---|
| Debug | Luồng đi, từng bước khởi động |
| Info | Sự kiện vòng đời (dockerd ready, listener mở, cert reload), một dòng/request của proxy |
| Warn | Suy giảm, best-effort hỏng, retry |
| Error | Thất bại hệ thống (dockerd chết, store hỏng) |

`info` phải còn đọc được câu chuyện vận hành; message tiếng Anh; **không log secret, token, key, private key, env vars nhạy cảm** — log lý do chặn policy thì được, log env của request thì không.

**Client ra ngoài** (unix socket nội bộ, API bên ngoài): luôn qua `context` có timeout; giới hạn đọc thân request trước khi xử lý (mẫu: `io.LimitReader` theo `MaxBody`); stream lớn (build context, logs -f) phải chảy qua chứ không đệm cả vào RAM; ghi một dòng log JSON cho mỗi request vào proxy (thời điểm, method, path, CN, quyết định).
