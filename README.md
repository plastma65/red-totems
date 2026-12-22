# harness (tên tạm)

Công cụ dòng lệnh cho AI agent kiểm thử bảo mật ứng dụng web đã được ủy quyền. Phạm vi, thời gian và tốc độ do code
kiểm soát ở tầng mạng, không dựa vào lời hứa của model.

**Trạng thái:** mới có khung dự án, chưa kiểm thử được gì. Thiết kế và các mốc nằm trong [PLAN.md](PLAN.md).

Chỉ dùng trên hệ thống mà bạn được chủ sở hữu cho phép bằng văn bản. Bản v0.1 sẽ chỉ chạy với lab cục bộ.

## Phát triển

Cần Python 3.11 trở lên.

```
pip install -e ".[test]"
harness --version
python -m pytest -m "not docker"
```

## Giấy phép

AGPL-3.0-only, xem [LICENSE](LICENSE).
