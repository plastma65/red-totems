# harness (tên tạm)

Công cụ dòng lệnh cho AI agent kiểm thử bảo mật ứng dụng web đã được ủy quyền. Phạm vi, thời gian và tốc độ do code
kiểm soát ở tầng mạng, không dựa vào lời hứa của model.

**Trạng thái:** xong M1 (manifest có chữ ký, luật phạm vi, audit log). Chưa có sandbox, proxy hay agent, nên chưa gửi
request nào tới mục tiêu. Thiết kế và các mốc nằm trong [PLAN.md](PLAN.md).

Chỉ dùng trên hệ thống mà bạn được chủ sở hữu cho phép bằng văn bản. Bản v0.1 sẽ chỉ chạy với lab cục bộ.

## Ký và kiểm tra manifest

Mẫu: [examples/engagement.example.json](examples/engagement.example.json).

1. Người duyệt tạo khóa: `harness keygen approver`. Gửi `approver.pub` cho người vận hành, và đọc fingerprint cho họ qua
   điện thoại hoặc gặp trực tiếp. Giữ kín `approver.key`.
2. Người vận hành tin khóa đó: `harness trust add approver.pub --name "Công ty ABC" --fingerprint sha256:...`
3. Người duyệt điền fingerprint vào `approver.key_id` rồi ký: `harness sign engagement.json --key approver.key`
4. Người vận hành kiểm tra: `harness verify engagement.json`

Danh sách khóa tin cậy nằm trong `~/.harness`, hoặc trong thư mục mà biến `HARNESS_HOME` chỉ tới.
`harness audit verify <thư mục run>` kiểm tra audit log của một lần chạy.

Chữ ký chỉ chứng minh người giữ khóa đã duyệt. Nó không chứng minh người đó có quyền với hệ thống; việc xác minh tên
miền nằm ở M6.

## Phát triển

Cần Python 3.11 trở lên.

```
pip install -e ".[test]"
harness --version
python -m pytest -m "not docker"
```

## Giấy phép

AGPL-3.0-only, xem [LICENSE](LICENSE). Thư viện bên ngoài: [THIRD_PARTY.md](THIRD_PARTY.md).
