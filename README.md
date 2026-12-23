# FB → Telegram Notifier (Rust Edition)

Công cụ tự động theo dõi bài đăng mới nhất từ các trang/hồ sơ Facebook cụ thể (ví dụ `https://www.facebook.com/quocanhld`) và gửi thông báo tức thì qua **Telegram Bot** — được viết lại hoàn toàn bằng **Rust** (Axum + Tokio + Chrome DevTools Protocol thuần Rust) với **100% tương thích giao diện Web Dashboard, REST API, dữ liệu `store.json` và chuẩn bảo mật** so với phiên bản Node.js.

## Điểm nâng cấp của phiên bản Rust vs Node.js

| Tiêu chí | Phiên bản Rust (`fb-telegram-notifier-rs`) | Phiên bản Node.js (Legacy) |
| --- | --- | --- |
| **Triển khai** | File thực thi gốc độc lập (`fb-telegram-notifier.exe` + `fb-login.exe`), không cần Node.js hay `node_modules` | Cần Node.js 18+ và `npm install` (`playwright-core`, `express`, ...) |
| **HTTP Server & Concurrency** | **Axum 0.7 + Tokio** đa luồng an toàn bộ nhớ, tiêu thụ RAM rất thấp | Express + single-threaded event loop |
| **Điều khiển trình duyệt** | **CDP WebSocket thuần Rust** (`tokio-tungstenite`), gọi trực tiếp `CreateProcessW` (không qua shell/PowerShell) | `playwright-core` + script PowerShell trung gian |
| **TLS & Build trên Windows** | `x86_64-pc-windows-gnu` + Windows **Schannel** (`native-tls`) — **không cần MSVC, không cần OpenSSL** | Phụ thuộc runtime Node.js & OpenSSL đi kèm |
| **Tương thích dữ liệu & UI** | 100% tương thích `public/*`, `/api/*`, `.env`, `data/store.json`, `data/fb-cookies.json`, `data/fb-session-status.json` | Phiên bản gốc (được giữ nguyên hoàn toàn) |

## Tính năng chính

- **Chọn trang theo dõi linh hoạt**: Thêm nhiều trang Facebook bằng URL đầy đủ hoặc username (`quocanhld`, `https://www.facebook.com/quocanhld`, `profile.php?id=...`), bật/tắt từng trang hoặc dùng `Bật tất cả` / `Tắt tất cả` (lưu nguyên tử 1 lần duy nhất).
- **Chống gửi trùng & xử lý bài ghim (Pinned Post)**: Lưu tới 300 ID bài viết và 300 dấu vân tay nội dung/ảnh (chuẩn hóa Unicode NFD tiếng Việt) cho mỗi trang nên bài ghim đầu trang không che khuất bài mới; chỉ đánh dấu đã xem **sau khi gửi Telegram thành công** (bài lỗi mạng sẽ tự thử lại ở lượt sau).
- **Lập lịch thông minh**: Quét theo chu kỳ ngẫu nhiên (`13–15s` mặc định) trong khung giờ hoạt động (`16:00–22:00`, hỗ trợ cả khung giờ qua nửa đêm), lọc bỏ bài cũ theo `maxPostAgeMinutes` (`60` phút mặc định; đặt `0` để không giới hạn).
- **2 chế độ đọc bài viết**:
  1. **Trình duyệt Chromium tích hợp qua CDP thuần Rust (mặc định)**: Tự tìm trình duyệt có sẵn trên máy (**Cốc Cốc → Google Chrome → Microsoft Edge → Brave**), bóc tách trực tiếp từ Facebook Relay/GraphQL NDJSON + SSR JSON (có dự phòng DOM), hỗ trợ đăng nhập 1 lần qua hồ sơ riêng hoặc dán Cookies JSON.
  2. **RSS Feed URL (tùy chọn từng trang)**: Hỗ trợ RSS 2.0 & Atom công khai với bộ giải mã thực thể XML một lượt (hỗ trợ emoji Unicode `> 0xFFFF`, không double-unescape, hỗ trợ `<guid>`), chống SSRF, giới hạn 2MB/15s và lọc URL `http:`/`https:`.

## Đảm bảo bảo mật (Parity `FB-C1`..`FB-L2`, `FB-REG1`..`FB-REG3`)

- **Local-First & Fail-Closed (`FB-C1`)**:
  - Mặc định lắng nghe trên `127.0.0.1` (`HOST=127.0.0.1`); từ chối khởi động nếu bind non-loopback khi chưa cấu hình `FB_API_TOKEN` (trừ khi bật rõ `FB_ALLOW_UNAUTHENTICATED_LAN=true`).
  - Bảo vệ mọi `/api/*` bằng kiểm tra `Host` allowlist chống DNS Rebinding (kể cả `GET /api/health`), tùy chọn `FB_API_TOKEN` (`X-API-Token` / `Authorization: Bearer`, so sánh hằng thời gian bằng `subtle`), chống CSRF (`Sec-Fetch-Site`, `Origin`/`Referer` + bắt buộc `X-Requested-With: fetch`) và giới hạn payload `2MB`.
  - Che toàn bộ bí mật (`telegramBotToken`, `botAccessPin`, `chromePath`, `pinVersion`) khỏi phản hồi `GET /api/state` và `PUT /api/settings`.
  - `CHROME_PATH` chỉ được cấu hình qua `.env`: từ chối (`400`) nếu gửi qua HTTP API, chặn đường dẫn UNC (`\\...`, `//...`, `\\?\UNC\...`), ký tự điều khiển và kiểm tra allowlist tên tệp Chromium; khởi chạy trình duyệt trực tiếp bằng `Command::new` không qua shell/PowerShell (`FB-REG1`).
- **Phân quyền Telegram Bot & chống brute-force (`FB-C2`, `FB-M1`, `FB-REG2`, `FB-REG3`)**:
  - Mặc định đóng truy cập công khai (`ALLOW_PUBLIC_BOT_ACCESS=false`); chỉ **Admin** (`TELEGRAM_CHAT_ID`) mới được dùng `/add`, `/toggle`, `/remove`, `/check` và các nút quản trị.
  - Khi bật truy cập công khai kèm `BOT_ACCESS_PIN`: so sánh PIN constant-time (`subtle`), xoay vòng phiên tự động theo `pinVersion` + `pinDigest`, khóa theo `chat_id` sau 5 lần sai trong 15 phút.
  - Chống chồng chéo `getUpdates` bằng bộ đếm thế hệ `poll_gen`, che token trong mọi nhật ký lỗi (`/bot<REDACTED>`), phân biệt timeout nội bộ với lệnh dừng `stop_polling()`, và tự động retry HTTP `429` theo `parameters.retry_after`.
- **Chống XSS & SSRF (`FB-H1`, `FB-H4`)**:
  - `sanitize_http_url` chặn `javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`, ký tự điều khiển và đường dẫn tương đối trên cả RSS, Telegram HTML và Web Dashboard (không dùng inline `onclick=`/`onerror=`).
  - Chống SSRF đầy đủ cho RSS và tải ảnh Telegram: chặn mọi dải IPv4/IPv6 nội bộ, loopback, link-local, metadata, CGNAT, ULA; chống DNS Rebinding (pin IP đã phân giải), kiểm tra lại từng bước chuyển hướng (tối đa 5 bước), giới hạn `2MB` cho RSS và `10MB` cho ảnh Telegram.
- **Lưu trữ nguyên tử & ưu tiên `.env` (`FB-H2`, `FB-H5`, `FB-M3`, `FB-M6`, `FB-L1`, `FB-L2`)**:
  - Ghi file nguyên tử (`tmp` + `rename` có thử lại khi gặp khóa tệp Windows), tự sao lưu sang `store.json.corrupt.<timestamp>.bak` nếu JSON hỏng, không bao giờ xóa dữ liệu khi gặp lỗi I/O tạm thời.
  - Giá trị `.env` (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `BOT_ACCESS_PIN`, `CHROME_PATH`) luôn ưu tiên hơn `data/store.json` tại runtime và không bao giờ bị ghi ngược xuống đĩa.
  - Xác thực cookies Facebook yêu cầu đủ cả `c_user` và `xs`.

## Yêu cầu hệ thống

- **Nếu dùng file `.exe` đã biên dịch sẵn**: Chỉ cần Windows + một trong các trình duyệt **Cốc Cốc**, **Google Chrome**, **Microsoft Edge**, hoặc **Brave** (không cần cài Rust hay Node.js).
- **Nếu tự biên dịch từ mã nguồn**:
  - **Rust 1.78+** với target `x86_64-pc-windows-gnu` (cài qua [rustup](https://rustup.rs/) — không cần Visual Studio/MSVC hay OpenSSL).

## Hướng dẫn biên dịch, kiểm thử & chạy nhanh

### 1. Biên dịch & kiểm thử (Cargo)

```powershell
# Biên dịch bản tối ưu (tạo target\release\fb-telegram-notifier.exe và target\release\fb-login.exe)
cargo build --release

# Chạy toàn bộ unit test & kiểm thử hồi quy bảo mật (FB-C1..FB-REG3)
cargo test

# Kiểm tra chất lượng mã bằng Clippy
cargo clippy --all-targets
```

### 2. Cấu hình `.env`

Sao chép `.env.example` thành `.env` và điền thông tin cần thiết (khuyên cấu hình `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `BOT_ACCESS_PIN`, `CHROME_PATH`, `FB_API_TOKEN` tại đây):

```powershell
Copy-Item .env.example .env
```

### 3. Khởi động ứng dụng

- **Cách 1 (Khuyên dùng trên Windows)**: Bấm đúp **`start.bat`**. Script tự ưu tiên chạy `target\release\fb-telegram-notifier.exe` (tự động fallback sang `fb-telegram-notifier.exe`, `target\debug\fb-telegram-notifier.exe`, hoặc `cargo run --release`), chờ `/api/health` sẵn sàng rồi tự mở trình duyệt.
- **Cách 2 (Chạy trực tiếp file binary đơn lẻ)**:
  ```powershell
  .\target\release\fb-telegram-notifier.exe
  ```
- **Cách 3 (Chạy qua Cargo)**:
  ```powershell
  cargo run --release --bin fb-telegram-notifier
  ```

> **Triển khai gọn nhẹ (Single-Binary)**: Bạn có thể chép `fb-telegram-notifier.exe`, `fb-login.exe`, thư mục `public/`, `start.bat`, `login-facebook.bat` và `.env` sang bất kỳ thư mục Windows nào khác để chạy độc lập mà không cần Rust toolchain hay `target/`.

### 4. Cấu hình Telegram Bot & chọn trang (chỉ làm 1 lần)

1. Mở trình duyệt tại **http://127.0.0.1:3456** (hoặc **http://localhost:3456**).
2. Nhắn tin cho [@BotFather](https://t.me/BotFather) → `/newbot` → lấy **Bot Token** và đặt vào `TELEGRAM_BOT_TOKEN` trong `.env` (hoặc nhập trên Web Dashboard).
3. Mở khung chat với Bot bạn vừa tạo và gửi `/start`.
4. Quay lại Web Dashboard → bấm **Tìm ID** bên cạnh ô **Chat ID** → chọn cuộc trò chuyện Admin.
5. Bấm **💾 Lưu cài đặt** → bấm **✉️ Gửi tin thử** để xác nhận kết nối.
6. Trang mẫu `https://www.facebook.com/quocanhld` đã được thêm sẵn; bạn có thể thêm trang khác và bật/tắt bằng công tắc.

## Đăng nhập Facebook (cho trang cá nhân / nội dung giới hạn)

Fanpage công khai có thể quét trực tiếp. Với trang cá nhân yêu cầu đăng nhập, chọn 1 trong 2 cách tại mục **🔐 Xác thực Facebook**:

- **Cách 1 (Khuyên dùng)**: Bấm **🌐 Mở trình duyệt đăng nhập FB** trên Dashboard, hoặc chạy **`login-facebook.bat`** (tự gọi `target\release\fb-login.exe`, fallback `target\debug\fb-login.exe` hoặc `cargo run --release --bin fb-login`). Đăng nhập Facebook trong cửa sổ hồ sơ riêng vừa mở; ngay khi phát hiện đủ cookie `c_user` và `xs` qua CDP, ứng dụng sẽ tự lưu phiên, hiện thông báo xanh và tự đóng cửa sổ.
- **Cách 2**: Dùng tiện ích *Cookie-Editor* trên tab `facebook.com` đã đăng nhập → Export JSON (hoặc dán chuỗi header `c_user=...; xs=...;`) → bấm **🍪 Dán Cookies** và lưu. Cần đủ cả **`c_user`** và **`xs`**.

## Biến môi trường (`.env`)

| Biến | Mặc định | Mô tả |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Địa chỉ lắng nghe (non-loopback bắt buộc có `FB_API_TOKEN`) |
| `PORT` | `3456` | Cổng chạy Web Dashboard & REST API |
| `FB_API_TOKEN` | *(trống)* | Token bảo vệ toàn bộ `/api/*` (ngoại trừ `GET /api/health`) |
| `FB_ALLOW_UNAUTHENTICATED_LAN` | `false` | Cho phép bind non-loopback không cần token *(không khuyến khích)* |
| `TELEGRAM_BOT_TOKEN` | *(trống)* | Token Telegram Bot (ưu tiên hơn `store.json`, không ghi ra đĩa) |
| `TELEGRAM_CHAT_ID` | *(trống)* | Chat ID / Group ID / Channel ID của Admin chính |
| `ALLOW_PUBLIC_BOT_ACCESS` | `false` | Cho phép tài khoản Telegram khác kết nối bot (mặc định tắt) |
| `BOT_ACCESS_PIN` | *(trống)* | Mã PIN mở khóa khi bật `ALLOW_PUBLIC_BOT_ACCESS=true` |
| `CHECK_INTERVAL_MIN_SECONDS` | `13` | Thời gian chờ tối thiểu giữa các lượt quét (3..86400 giây) |
| `CHECK_INTERVAL_MAX_SECONDS` | `15` | Thời gian chờ tối đa giữa các lượt quét (3..86400 giây) |
| `ACTIVE_HOURS_ENABLED` | `true` | Bật/tắt giới hạn khung giờ quét tự động |
| `ACTIVE_START_TIME` | `16:00` | Giờ bắt đầu chạy tự động (`HH:MM`) |
| `ACTIVE_END_TIME` | `22:00` | Giờ kết thúc chạy tự động (`HH:MM`) |
| `CHROME_PATH` | *(tự tìm)* | Đường dẫn file thực thi Chromium (chỉ cấu hình qua `.env`) |
| `HEADLESS` | `true` | Chạy trình duyệt ẩn nền (`true`) hay hiện cửa sổ (`false`) |
| `CHROMIUM_NO_SANDBOX` | `false` | Chỉ áp dụng trên Linux/Docker (hoàn toàn bị bỏ qua trên Windows) |
| `RUST_LOG` | `info` | Mức log `tracing` (`error`, `warn`, `info`, `debug`, `trace`) |

## Lệnh điều khiển trực tiếp trên Telegram

Mặc định chỉ tài khoản **Admin** (`TELEGRAM_CHAT_ID`) sử dụng được bot (`ALLOW_PUBLIC_BOT_ACCESS=false`). Nếu bật `ALLOW_PUBLIC_BOT_ACCESS=true` (khuyên đặt kèm `BOT_ACCESS_PIN`), các tài khoản phụ sau khi `/unlock <PIN>` chỉ dùng được các lệnh xem và bật/tắt thông báo cá nhân — các lệnh thay đổi danh sách trang và quét luôn giới hạn cho **Admin**.

| Lệnh | Quyền | Chức năng |
| --- | :---: | --- |
| `/start` | Tất cả | Mở bảng nút bấm điều khiển nhanh |
| `/help` | Tất cả | Xem hướng dẫn sử dụng (chỉ hiện lệnh quản trị cho Admin) |
| `/list` | Tất cả | Xem danh sách trang (Admin có thêm nút bật/tắt từng trang) |
| `/latest` | Tất cả | Xem bài mới nhất gần đây của các trang đang theo dõi |
| `/notify` | Tất cả | Bật/tắt nhận thông báo trên riêng tài khoản Telegram hiện tại |
| `/status` | Tất cả | Xem trạng thái lịch chạy, bộ lọc tuổi bài và số trang đang bật |
| `/id` | Tất cả | Lấy Chat ID của cuộc trò chuyện hiện tại |
| `/unlock <PIN>` | Người dùng mới | Mở khóa bot khi chế độ công khai có đặt mã PIN |
| `/add <url_hoặc_slug> [Tên]` | **Admin** | Thêm trang Facebook mới |
| `/toggle <slug>` | **Admin** | Bật/tắt thông báo cho trang |
| `/remove <slug>` | **Admin** | Xóa trang khỏi danh sách |
| `/check` | **Admin** | Quét kiểm tra bài mới ngay lập tức |

## Ghi chú chuyển đổi từ bản Node.js (Migration)

- Thư mục phiên bản Node.js cũ (`fb-telegram-notifier`) **được giữ nguyên 100%, không bị chỉnh sửa hay ghi đè**.
- Toàn bộ cấu trúc tệp trong `data/` (`data/store.json`, `data/fb-cookies.json`, `data/fb-session-status.json`, `data/browser-profile/`) và file `.env` hoàn toàn tương thích giữa hai phiên bản. Để chuyển dữ liệu đang dùng từ bản Node.js sang bản Rust, bạn chỉ cần sao chép file `.env` và thư mục `data/` sang `fb-telegram-notifier-rs/` rồi khởi động bằng `start.bat`.

## Cấu trúc dự án

```text
fb-telegram-notifier-rs/
├── Cargo.toml                        # Khai báo 2 binary (fb-telegram-notifier, fb-login) & phụ thuộc thuần Rust
├── .env.example                      # Mẫu cấu hình biến môi trường
├── .gitignore
├── README.md
├── app-icon.ico                      # Biểu tượng ứng dụng cho shortcut Windows
├── start.bat                         # Khởi chạy nhanh trên Windows (đợi /api/health rồi mở trình duyệt)
├── login-facebook.bat                # Mở trình duyệt hồ sơ riêng để đăng nhập Facebook (fb-login)
├── data/                             # Lưu data/store.json, data/fb-cookies.json, data/fb-session-status.json và data/browser-profile/
├── docs/
│   └── ARCHITECTURE.md               # Đặc tả kỹ thuật kiến trúc & bảo mật Rust
├── public/                           # Giao diện Web Dashboard (tương thích 100% REST API)
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── src/
│   ├── lib.rs                        # Khai báo module thư viện dùng chung
│   ├── main.rs                       # Binary chính: nạp .env, kiểm tra bind, khởi chạy Axum + scheduler + polling
│   ├── config.rs                     # EnvProvider, kiểm tra fail-closed bind & cấu hình server
│   ├── error.rs                      # AppError (thiserror) & ánh xạ HTTP status
│   ├── models.rs                     # Schema dữ liệu camelCase & mặt nạ bí mật (MaskedSettings)
│   ├── server.rs                     # Axum Router, middleware bảo mật (Host/Token/CSRF) & 20 endpoint /api/*
│   ├── bin/
│   │   └── fb_login.rs               # Binary đăng nhập Facebook trực quan qua CDP & theo dõi cookie c_user/xs
│   ├── services/
│   │   ├── store.rs                  # Lưu trữ JSON nguyên tử, sao lưu .bak khi hỏng, ưu tiên .env
│   │   ├── facebook_scraper.rs       # CDP client, SharedBrowserPool mutex, bóc Relay/GraphQL & dự phòng DOM
│   │   ├── rss_fetcher.rs            # Đọc RSS 2.0 / Atom (single-pass entities, emoji, chống XSS/SSRF, 2MB)
│   │   ├── telegram.rs               # Bot API (retry 429), RBAC Admin/PIN/lockout, polling poll_gen
│   │   └── monitor.rs                # Hàng đợi tuần tự, lịch chạy bền bỉ, lọc bài ghim & mark-seen-after-send
│   └── utils/
│       ├── browser_finder.rs         # Tự tìm Cốc Cốc/Chrome/Edge/Brave & kiểm tra nghiêm ngặt CHROME_PATH
│       ├── facebook_url.rs           # Chuẩn hóa URL Facebook nghiêm ngặt & trích xuất ID bài viết ổn định
│       ├── network_safety.rs         # sanitize_http_url, lọc IPv4/IPv6 nội bộ, chống DNS rebinding & redirect SSRF
│       ├── post_age.rs               # Phân tích mốc thời gian Facebook (VN/EN/ISO/Unix) & tạo fingerprint NFD
│       └── schedule.rs               # Khung giờ hoạt động (kể cả qua nửa đêm) & chu kỳ quét ngẫu nhiên
└── tests/
    ├── core_tests.rs                 # Kiểm thử chức năng cốt lõi
    └── security_regression_tests.rs  # Kiểm thử hồi quy bảo mật toàn diện (FB-C1..FB-L2, FB-REG1..FB-REG3)
```
