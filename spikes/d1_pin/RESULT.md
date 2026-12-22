# Thử nghiệm D1: `mitmproxy` có ghim được địa chỉ IP đã kiểm tra không?

Ngày 2026-12-22. **Kết quả: được, D1 đứng vững, với các điều kiện ở mục "Điều kiện bắt buộc".**

`mitmproxy` nối tới đúng địa chỉ IP mà `policy.decide()` đã duyệt, trong khi SNI, việc kiểm tra chứng chỉ và header
`Host` vẫn dùng tên miền. Sau khi ghim, không có lần phân giải tên nào nữa.

**Cập nhật khi xong M2:** code thử nghiệm đã được thay bằng proxy thật, `src/red_totems/proxy.py`. Các ca kiểm tra dưới đây,
kể cả ca đối chứng, nay nằm trong `tests/in_proxy_image` và chạy trên proxy thật. Code thử nghiệm còn ở commit `9c94778`.
Phần dưới giữ nguyên như lúc thử, trừ vài ghi chú về M2.

## Đã chạy trên

| | Python | mitmproxy | Kết quả |
|---|---|---|---|
| Container Linux, `--network none` | 3.12.16 | 12.3.2 | 19 đạt |
| Windows 11 | 3.13.17 | 12.3.2 | 16 đạt, 3 bỏ qua (cần container DNS) |

`mitmproxy` làm TLS bằng OpenSSL 4.0.3 đi kèm `cryptography` 50.0.2, không phải OpenSSL của Python.

Mọi máy chủ đều nằm trong `127.0.0.0/8`. `127.0.0.2` là máy được duyệt. `127.0.0.3` là canary: cùng cổng và **có chứng
chỉ hợp lệ cho cùng tên miền**, nên nếu proxy đi nhầm thì TLS không chặn giúp.

## Cách làm

1. Hook `request`: phân giải tên một lần, đưa địa chỉ vào `decide()`, được phép thì ghi lại.
2. Hook `server_connect`: đổi địa chỉ đích thành địa chỉ đã ghi và đặt SNI bằng tên miền. Không có bản ghi thì từ chối.

## Quan sát được

| Tình huống | Kết quả |
|---|---|
| HTTPS và HTTP bình thường | tới `127.0.0.2`; SNI và `Host` là tên miền; phân giải 1 lần |
| Client gửi SNI khác, hoặc không gửi | SNI lên máy đích vẫn là tên đã duyệt |
| Chứng chỉ của tên khác | 502, `hostname mismatch`, máy đích không nhận request nào |
| Chứng chỉ chỉ ghi địa chỉ IP | 502, `hostname mismatch`: việc kiểm tra dùng tên, không dùng IP |
| Chứng chỉ hết hạn; CA lạ | 502, đúng lý do |
| Tên miền đổi sang canary ở request thứ hai | 403 `address_out_of_scope`, canary không nhận kết nối nào |
| Địa chỉ đã ghim không phản hồi | 502, không phân giải lại, không thử địa chỉ khác |
| Header `Host` khác đích của `CONNECT` | 403 |
| Dữ liệu không phải HTTP trong đường hầm `CONNECT` | đóng, máy đích không nhận kết nối nào |
| Phân giải tên bị lỗi | 403 |

**Không phân giải lại** được kiểm tra bằng hai cách:

- Audit hook của Python ghi mọi lời gọi phân giải tên từ code Python trong tiến trình (cả hai hệ điều hành).
- Trong container, máy chủ DNS duy nhất là của bài test: truy vấn A đầu tiên trả `127.0.0.2`, các truy vấn sau trả
  canary. Một request chỉ sinh ra một truy vấn A. Cách này thấy cả truy vấn từ phần không viết bằng Python.

**Ca đối chứng**, để biết bài test phát hiện được lỗi:

- Chỉ kiểm tra mà không ghim: `mitmproxy` tự phân giải lần hai và **request tới canary**, dù `decide()` đã nói được phép.
- Hook `server_connect` ném lỗi: `mitmproxy` ghi log rồi đi tiếp, **request cũng tới canary**.
- Không tự đặt SNI: `mitmproxy` dùng SNI do client chọn.

## Điều kiện bắt buộc cho proxy của M2

1. **Từ chối trước, cho phép sau** trong mọi hook. Lỗi trong addon không làm `mitmproxy` dừng, nên hook phải đặt trạng
   thái từ chối ở dòng đầu và chỉ gỡ ở dòng cuối.
2. Luôn tự đặt `server.sni`.
3. `connection_strategy=lazy`. Với mặc định `eager`, `mitmproxy` nối ngay khi có `CONNECT`, trước khi có request để kiểm
   tra. Addon thử nghiệm từ chối trường hợp đó, nên cấu hình sai chỉ làm hỏng HTTPS chứ không mở đường.
4. So sánh header `Host` với đích của `CONNECT`.
5. Không bao giờ mở `ssl_insecure` cho người dùng: nó tắt việc kiểm tra chứng chỉ.
6. `onboarding=False`, nếu không `mitmproxy` tự trả lời cho tên `mitm.it`.
7. Khóa đúng phiên bản `mitmproxy` và chạy lại bài test này khi nâng cấp. Kết quả dựa vào thứ tự hook bên trong nó.

## Giới hạn và phần chưa kiểm tra

M2 đã giải quyết phần lớn mục này: IPv6, kết nối song song, mạng Docker của lab, tên có nhiều địa chỉ và địa chỉ của
chính proxy đều có test; WebSocket bị từ chối; body không được gửi theo luồng. Xem giới hạn còn lại trong `README.md`.

- Mỗi request mở một kết nối mới tới máy đích, vì `mitmproxy` tìm kết nối cũ theo tên còn kết nối đang mở mang địa chỉ IP.
  Với giới hạn vài request mỗi giây thì chấp nhận được. Mặt tốt là mỗi request đều được phân giải và kiểm tra lại.
- HTTP/2 và HTTP/3 đã tắt, chưa thử. Máy đích chỉ nói HTTP/2 sẽ không dùng được.
- Chưa thử WebSocket, body lớn gửi theo luồng (`stream_large_bodies`), IPv6 và nhiều kết nối song song.
- `mitmproxy` chặn việc nối vào chính nó dựa trên tên, trước khi địa chỉ được ghim. Proxy của M2 phải tự từ chối địa chỉ
  và cổng của mình.
- Khi tên có nhiều địa chỉ, bài test chỉ dùng địa chỉ đầu tiên. M2 cần chốt cách chọn.
- Chưa thử với máy đích thật hay mạng Docker của lab; đó là phần tiếp theo của M2.

## Giấy phép

Đọc từ metadata của từng gói đã cài, và từ danh sách thành phần (SBOM) trong hai gói Rust. **Không gói nào buộc phải nhận
theo GPL hay AGPL.** Đây là kết quả đọc metadata, không phải tư vấn pháp lý.

| Gói | Giấy phép |
|---|---|
| mitmproxy, mitmproxy_rs, mitmproxy_linux | MIT |
| ldap3 | LGPL-3.0 |
| urwid | LGPL-2.1-only |
| certifi; publicsuffix2 | MPL-2.0; MIT và MPL-2.0 |
| mitmproxy-windows (chỉ Windows) | LGPL-3.0-or-later |
| pydivert (chỉ Windows) | LGPL-3.0-or-later **hoặc** GPL-2.0-or-later, được chọn LGPL |
| các gói còn lại | MIT, BSD, Apache-2.0, PSF-2.0 |

- Hai gói chỉ dành cho Windows không có mặt nếu proxy chỉ chạy trong container Linux.
- `mitmproxy-linux-redirector` chứa chữ "GPL": đó nhiều khả năng là nhãn khai báo với kernel khi nạp eBPF. Mã
  nguồn của nó ghi MIT.
- `mitmproxy_rs` cần **Python 3.12 trở lên**, còn dự án khai báo 3.11+. Nếu `mitmproxy` chỉ nằm trong image của proxy thì
  không ảnh hưởng tới phần còn lại.

`mitmproxy` chỉ nằm trong image của proxy, không nằm trong `pyproject.toml`. Giấy phép đã ghi vào `THIRD_PARTY.md`.

## Chạy lại

Chuyển sang commit `9c94778` (`git switch --detach 9c94778`), rồi chạy từ thư mục gốc của repo, trong PowerShell. Chỉ
bước build cần mạng.

```powershell
docker build -t harness-d1-spike spikes/d1_pin
```

```powershell
docker run --rm --network none -e PYTHONPATH=/work/src -v "${PWD}/src:/work/src:ro" -v "${PWD}/spikes/d1_pin:/work/spike:ro" -v "${PWD}/spikes/d1_pin/resolv.conf:/etc/resolv.conf:ro" harness-d1-spike python -B -m pytest /work/spike -p no:cacheprovider -v
```
