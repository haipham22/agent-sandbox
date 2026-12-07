---
paths: ["**/*.go", "**/go.mod", "**/Makefile"]
---

# Go — bố cục repo

```
main.go                # mỏng: cobra root + parse config, wire các package, không logic
internal/<pkg>/        # một package một việc; không export ra ngoài module
npx/                   # launcher đa sandbox (Node, không dependency runtime)
Makefile .golangci.yml
```

- **Import chia ba khối, cách nhau một dòng trống, theo thứ tự:** ① thư viện chuẩn · ② bên ngoài (`github.com/…`) · ③ module này. `gci` cưỡng chế (`sections: standard · default · localmodule`), `make check` đỏ khi lệch. Alias chỉ khi trùng tên package.
  ```go
  import (
      "context"
      "net/http"

      "github.com/foo/bar"

      "<module>/internal/policy"
  )
  ```
- **Test cùng package với thứ nó kiểm** (`policy_test.go` trong `internal/policy/`, package `policy`) — coverage Go chỉ tính trong package chạy test; cần test package ngoài thì dùng suffix `_test` (`package policy_test`).
- **Tên file theo thứ nó chứa** (`supervisor.go`, `pki.go`), không theo giao thức hay kiểu (`types.go`, `utils.go` chỉ khi thật sự là nơi duy nhất hợp lý).
- Package `internal/` không import chéo tùy tiện theo chiều vòng: `policy` thuần không import package có I/O.
