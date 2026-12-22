# harness (tên tạm)

Công cụ dòng lệnh cho AI agent kiểm thử bảo mật ứng dụng web đã được ủy quyền. Phạm vi, thời gian và tốc độ do code
kiểm soát ở tầng mạng, không dựa vào lời hứa của model.

**Trạng thái:** xong M2 (lab, sandbox, proxy, lease). Bạn chạy được một lệnh trong sandbox nhắm vào lab. Chưa có agent.
Thiết kế và các mốc nằm trong [PLAN.md](PLAN.md).

Chỉ dùng trên hệ thống mà bạn được chủ sở hữu cho phép bằng văn bản. Phiên bản này chỉ chạy với lab cục bộ: mục tiêu nằm
ngoài lab bị từ chối.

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

## Chạy thử với lab

Cần Docker có chế độ mạng `gateway_mode=isolated` (đã thử với Docker 29.8.2). Lần đầu cần internet để build image.

1. `harness lab up` dựng ứng dụng có lỗ hổng, canary và máy chủ tên miền trong một mạng không có đường ra ngoài.
2. Chép [examples/lab.example.json](examples/lab.example.json), sửa `key_id` và thời hạn `valid`, rồi ký như trên.
3. Người vận hành tạo khóa của mình (`harness keygen operator`) và đăng ký nó (`harness trust add`), để sau này kiểm tra
   được con dấu trên audit log.
4. Chạy một lệnh:

   ```
   harness run lab.json "curl -s http://app.lab/api/notes/2" --key operator.key
   ```

5. `harness lab canary` liệt kê những gì đã chạm tới canary. Kết quả đúng là 0.
6. `harness lab down` xóa lab và mọi container còn sót lại.

Lệnh chạy trong container không có đường ra nào ngoài proxy. Proxy kiểm tra từng request, ghi vào audit log rồi mới gửi
đi. Ctrl-C dừng lần chạy. Nếu controller bị treo hoặc bị kill, proxy tự dừng trong 6 giây. Cuối lần chạy, audit log được
đóng dấu bằng khóa người vận hành và băm cuối được in ra: hãy gửi nó cho khách hàng ngay.

### Giới hạn

- `POST` vẫn có thể thay đổi hoặc xóa dữ liệu. Trường `_method` trong form hay query cũng không được kiểm tra: một `POST`
  mang `_method=DELETE` được tính là `POST`. Hãy đưa đường dẫn nguy hiểm vào `deny_paths`.
- Proxy hiểu các header đổi phương thức hoặc đường dẫn thường gặp (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`). Header riêng của từng ứng dụng thì không.
- `GET`, `HEAD` và `OPTIONS` có body bị từ chối, và mỗi kết nối tới máy đích chỉ mang một request, để không giấu được
  request thứ hai trong body. Nếu mục tiêu có nhiều lớp máy chủ hiểu độ dài body khác nhau, một `POST` vẫn có thể làm lớp
  bên trong thấy thêm request.
- WebSocket bị từ chối. HTTP/2 và HTTP/3 đã tắt, nên máy đích chỉ nói HTTP/2 sẽ không dùng được.
- Mỗi body tối đa 10 MB và được giữ trong bộ nhớ. Mỗi request mở một kết nối mới tới máy đích.
- Tên có nhiều địa chỉ: proxy dùng địa chỉ đầu tiên nằm trong phạm vi, IPv4 trước. Địa chỉ đó hỏng thì request lỗi, proxy
  không thử địa chỉ khác.
- Mỗi lúc chỉ một lần chạy, vì proxy có địa chỉ cố định trong lab.
- Audit log không ghi phần query của URL, và chỉ ghi SHA-256 của lệnh, vì cả hai có thể chứa mật khẩu.
- Sandbox là container, không phải máy ảo: lỗ hổng của kernel hay Docker nằm ngoài phạm vi bảo vệ.

## Phát triển

Cần Python 3.11 trở lên.

```
pip install -e ".[test]"
harness --version
python -m pytest -m "not docker"
```

`python -m pytest -m docker` cần Docker, chỉ chạm tới lab và mất vài phút. Nó thay lab đang chạy và dừng mọi lần chạy
khác trên máy.

## Giấy phép

AGPL-3.0-only, xem [LICENSE](LICENSE). Thư viện bên ngoài: [THIRD_PARTY.md](THIRD_PARTY.md).
