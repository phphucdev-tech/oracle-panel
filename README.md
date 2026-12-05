# Oracle Panel

[![CI](https://github.com/phphucdev-tech/oracle-panel/actions/workflows/ci.yml/badge.svg)](https://github.com/phphucdev-tech/oracle-panel/actions/workflows/ci.yml)

Task manager trên web cho VM Linux, viết cho 2 VM Oracle Cloud Always Free (1 GB RAM). Xem CPU, RAM, mạng, đĩa theo thời gian thực; kill tiến trình; start/stop/restart dịch vụ systemd; xem cổng đang nghe; đọc journal; chạy lệnh shell. Backend là Python chuẩn cộng paramiko, frontend là JavaScript thuần, không bước build.

![Tổng quan](docs/screenshots/overview.webp)
![Tiến trình](docs/screenshots/processes.webp)

<sub>IP trong ảnh đã được thay bằng địa chỉ nội bộ giả.</sub>

## Cách chạy

| Chế độ | Ở đâu | Đăng nhập |
| --- | --- | --- |
| `local` | Chạy trên VM1 sau Cloudflare Tunnel; VM1 dùng lệnh cục bộ, VM2 qua OpenSSH với host key được ghim | Mã TOTP |
| `ssh` (desktop) | Chạy trên máy Windows, giữ một kết nối SSH tới mỗi VM, chỉ nghe `127.0.0.1` | Không cần: token phiên được nhúng vào trang |

VM2 không cần cài agent. Script `remote_probe.py` được đẩy qua `python3 -` mỗi lần lấy mẫu; độ chênh (CPU %, tốc độ mạng/đĩa) tính ở phía panel trong `metrics.py`.

## Điểm kỹ thuật

- **Số liệu realtime qua SSE**: một luồng lấy mẫu dùng chung cho mọi tab đang mở, đánh thức các stream ngay khi có mẫu mới. Ít nhất 5 giây gửi một frame, nên probe bị treo hiện thành "dữ liệu cũ" và Cloudflare không cắt kết nối. Không còn ai xem sau 30 giây thì ngừng lấy mẫu. Độ trễ dữ liệu tính theo đồng hồ server, không phụ thuộc đồng hồ trình duyệt.
- **Kill an toàn**: gửi kèm PID và thời điểm khởi động của tiến trình. Nếu PID đã bị tái sử dụng cho tiến trình khác thì từ chối.
- **Danh sách đĩa** gộp theo thiết bị, để bind mount của `PrivateTmp` không hiện thành phân vùng thừa.

## Bảo mật

Ai có phiên hợp lệ là có quyền chạy shell và sudo trên VM. Đây là công cụ quản trị cho một người, nên phần bảo vệ tập trung vào cửa vào:

- **Đăng nhập**: TOTP, chặn dùng lại mã đã dùng. Sai 5 lần thì khóa IP 15 phút; tổng 20 lần trên mọi IP thì khóa toàn bộ.
- **Request**: kiểm tra Origin cho POST và Host cho preflight. Xác thực xong mới đọc body của lệnh quản trị. Từ chối Content-Length sai/trùng/quá 64 KB và Transfer-Encoding lạ.
- **Tài nguyên**: tối đa 24 kết nối HTTP và 16 stream SSE, timeout 10 giây cho kết nối không gửi dữ liệu. Unit systemd giới hạn `MemoryHigh=192M`, `MemoryMax=300M`, `CPUQuota=50%`, `TasksMax=64`.
- **Header**: CSP chỉ cho script cùng origin, chặn iframe, có Permissions-Policy.
- **Dữ liệu riêng**: khóa SSH và danh sách VM nằm ngoài thư mục ứng dụng (quyền `600`) và không bao giờ được phục vụ qua HTTP.
- **Nhật ký**: mọi lần đăng nhập, kill, systemctl, lệnh shell đều được ghi lại; log tự xoay vòng ở 1 MB.

Giới hạn đã biết: trạng thái khóa và mã đã dùng nằm trong RAM nên mất khi restart. Token để trong `sessionStorage` nên script cùng origin đọc được. CSP vẫn cho inline style.

## Kiểm thử

`python -m unittest test_multi_server -v` chạy 13 test trên server HTTP thật, không cần VM:
- OTP sai, hết hạn, dùng lại; khóa theo IP và khóa toàn bộ; đăng xuất.
- Chọn VM; chặn đọc file riêng và path traversal.
- Request hỏng, body gửi chậm, vượt giới hạn kết nối, header bảo vệ.

CI chạy compile check và bộ test này mỗi lần push.

## Triển khai

- `deploy/oracle-panel.service`: unit systemd.
- `deploy/receive.sh`: đích duy nhất mà deploy key được phép chạy (`command=` trong `authorized_keys`). Script nhận tarball qua stdin (tối đa 5 MB), kiểm tra đủ file và compile thử, đổi sang bản mới, restart rồi gọi `/api/health`. Lỗi thì tự quay về bản cũ.
- `.github/workflows/deploy-server.yml`: CI gửi backend qua đường trên, host key được ghim (`StrictHostKeyChecking=yes`). Chỉ chạy khi repo đặt biến `DEPLOY_ENABLED=true`.

Quản lý mã OTP trên server:

```bash
python3 setup_auth.py ~/.config/oracle-panel/secrets.json             # tạo khóa TOTP mới
python3 setup_auth.py ~/.config/oracle-panel/secrets.json --keep-totp # giữ khóa hiện tại
```

## Chạy trên Windows

```
copy config.example.json config.json   # điền host, user, key_path
OraclePanel.cmd                        # cài paramiko nếu thiếu, mở http://127.0.0.1:47620
```

## Giấy phép

Mã nguồn công khai để tham khảo, không cấp quyền sử dụng lại. Xem [LICENSE](LICENSE).
