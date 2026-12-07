---
paths: ["**/*.go", "**/Makefile", "**/.golangci.yml"]
---

# Go — `make check` phải chặn

Hai lệnh hợp đồng: `check` · `test`. `test` = `go test ./... -race`, **không `-coverpkg`**.

`check` đỏ khi:

1. `gofmt` lệch — chạy `gofmt -w` trước khi commit.
2. `go vet ./...` có finding.
3. `golangci-lint v2` có finding (`errcheck govet ineffassign staticcheck unused`); formatter `gofmt` + `gci` ba khối `standard · default · localmodule` (luật import 3 khối: `go-layout.md`); chạy qua `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2`, không đòi cài binary.
4. Import lệch ba khối (`gci` cưỡng chế).
5. Test không nằm cùng package với thứ nó kiểm, hoặc tên file không gợi nội dung.
6. Ký tự có dấu tiếng Việt (`[À-ỹ]`) ở dòng **không phải comment** trong `**/*.go` — code, log, lỗi bằng tiếng Anh.
7. Config/state để biến toàn cục thay vì truyền qua struct/constructor.
8. Log struct chứa secret, token, key.
