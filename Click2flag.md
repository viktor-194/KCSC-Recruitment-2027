# Click2flag
## Recon
- Bài này yêu cầu click đủ `10.000.000` lần thì có flag.
- Mỗi lần click có thể chọn các hệ số nhân 1, 2, 3, 5, 10
```js
// check session có tồn tại
function gardenOf(req) {
  if (!req.session.garden) {
    req.session.garden = { clicks: 0, tokens: BURST, refilledAt: Date.now() };
  }
  return req.session.garden;
}

// check session.synckey có phải là string không
function syncKey(req) {
  if (typeof req.session.syncKey !== "string") {
    req.session.syncKey = crypto.randomBytes(32).toString("hex");
  }
  return Buffer.from(req.session.syncKey, "hex");
}

// tạo HMAC với tham số do user kiểm soát là total - garden.clicks
function receiptFor(req, total) {
  return crypto
    .createHmac("sha256", syncKey(req))
    .update(`clicks:${total}`)
    .digest("hex");
}

// check total và given - receipt do user nhập
function receiptOk(req, total, given) {
  if (typeof given !== "string") return false;

  const expected = receiptFor(req, total);
  const value = given.trim().toLowerCase();

  return /^[0-9a-f]{64}$/.test(value) &&
    crypto.timingSafeEqual(Buffer.from(value), Buffer.from(expected));
}
```
----

- Khi đọc source code, mình thấy bài này có 3 route
### 1. /api/state
```js
function snapshot(req) {
  const garden = gardenOf(req);
  const solved = garden.clicks >= TARGET;

  return {
    ok: true,
    clicks: garden.clicks,
    target: TARGET,
    solved,
    receipt: receiptFor(req, garden.clicks),
    ...(solved ? { flag: FLAG } : {}),
  };
}
```
- Nó trả về kết quả trong đó có các trường:
    -  `ok`: luôn trả về true,
    -  `click`: trả về số lượng click đã thực hiện
    -  `target`: tar về target cần đạt
    -  `solved`: trả về true nếu garden.clicks >= TARGET
    -  `receipt`: trả về HMAC được kí bằng garden.clicks

### 2. /api/click
```js
// hàm có mục đích chính là phục hồi tokens sau mỗi 150 ms, tối đa 12 tokens (cố định)
function refill(garden, now) {
  const elapsed = now - garden.refilledAt;
  if (elapsed <= 0) return;

  garden.tokens = Math.min(BURST, garden.tokens + elapsed / REFILL_MS);
  garden.refilledAt = now;
}

app.post("/api/click", (req, res) => {
  const garden = gardenOf(req);
  const now = Date.now();

  refill(garden, now);

  if (garden.tokens < 1) {
    return res.status(429).json({ ok: false, error: "the garden needs a moment" });
  }
  garden.tokens -= 1;

  const requested = Number(req.body && req.body.multiplier);
  const tier = Number.isInteger(requested) && TIERS.has(requested) ? requested : 1;

  garden.clicks += tier;

  return res.json({ ...snapshot(req), gain: tier });
});
```
- Ở route này mỗi lần gọi nó sẽ check session.garden có tồn tại, phục hồi tokens.
- Check tokens có >= hơn 1, nếu pass thì tokens trừ đi 1.
- `requested` nhận dữ liệu từ request body đã được ép qua number.
- `tier` sẽ nhận `requested` nếu nó là số và nằm trong `TIER`(1, 2, 3, 5, 10), nếu 1 trong 2 sai thì tier được gán là 1.
- Cuối cùng cộng `tier` vào garden.clicks và gọi `snapshot` để lấy dữ liệu trả về qua response.

### 3. /api/sync
```js
app.post("/api/sync", (req, res) => {
  const garden = gardenOf(req);
  const body = req.body || {};
  const total = Number(body.total);

  if (!Number.isSafeInteger(total) || total < garden.clicks) {
    return res.status(400).json({ ok: false, error: "bad total" });
  }

  if (total > garden.clicks * OFFLINE_FACTOR + OFFLINE_GRACE) {
    return res.status(400).json({ ok: false, error: "bad total" });
  }

  if (!receiptOk(req, garden.clicks, body.receipt)) {
    return res.status(400).json({ ok: false, error: "bad receipt" });
  }

  garden.clicks = total;

  return res.json(snapshot(req));
});
```
- Route này check session.garden có tồn tại.
- `body` nhận dữ liệu từ request body còn riêng trường total sẽ được gán cho biến `total`.
- `if` thứ nhất check total có phải là số hoặc total >= garden.clicks
- `if` thứ 2 check total <= garden.clicks * OFFLINE_FACTOR (8) + OFFLINE_GRACE (200.000)
- `if` thứ 3 gọi `receiptOK` để check HMAC của `body.receipt` có khớp với regex `^[0-9a-f]{64}$` và có giống với HMAC của `garden.clicks` không.
- Nếu pass cả 3 thì garden.clicks sẽ được gán total.

## Exploit
- Nhìn vào `/api/sync` 2 `if` đầu có thể bypass dễ dàng, nhưng còn `if` thứ 3 nó yêu cầu 2 HMAC phải giống nhau. Ban đầu mình nghĩ là phải tìm cách để cho hàm `crypto.timingSafeEqual(Buffer.from(value), Buffer.from(expected))` hoạt động ngoài ý muốn để bypass, nhưng sau 1 hồi xem lại thì mình thấy 2 HMAC nó đang lấy để so sánh thì 1 cái được trả về qua response sau mỗi lần click và 1 cái là do mình gửi.
- HMAC do server trả về là HMAC được tạo từ garden.clicks - số lượng click hiện tại đã thực hiện.
- Nên là nếu lấy HMAC này để gửi qua trường `receipt` thì vẫn hợp lệ, vì lúc này số lần click vẫn chưa thay đổi -> HMAC mới ở lúc này vẫn giống với HMAC do server trả về.
- Đầu tiên gọi /api/state hoặc /api/click để lấy HMAC
<img width="680" height="382" alt="image" src="https://github.com/user-attachments/assets/9a489dd5-2862-4cc9-a8f4-d144cce5aa71" />

- Sau khi có được HMAC thì gọi /api/sync và gửi nó cùng với total.
- total nhập vào để vừa đủ để bypass 2 `if` đầu tiên - `0*8+200000 = 200000(total cần nhập)` và total vẫn chưa nhỏ hơn số click nên pass.
<img width="679" height="406" alt="image" src="https://github.com/user-attachments/assets/46ed5f0d-8b55-45c7-8aba-3368e9491069" />

- Tiếp tục làm như vậy đến khi >= 10.000.000
<img width="683" height="388" alt="image" src="https://github.com/user-attachments/assets/af5651e7-ccd6-49e9-85e2-2d0c6ccb9a71" />

-----

- Hoặc có thể viết script pythhon đơn giản để thực hiện(phần này mình viết sau giải):
```py
import requests

url = "http://localhost:8001"

s = requests.Session()
res = s.get(f"{url}/api/state", timeout=3)
data = res.json()
receipt = data.get("receipt")
total = data.get("clicks")

while True:
    payload = {
        "total": total*8+200000,
        "receipt": receipt
    }
    try:
        res = s.post(f"{url}/api/sync", json = payload, timeout=3)
        data = res.json()
        receipt = data.get("receipt")
        total = data.get("clicks")
        print("total", total)
        if "flag" in res.text:
            print(f"flag: {data.get('flag')}")
            break
    except Exception as e:
        print("err: ", e)
  ```
  - Kết quả:
```
total 200000
total 1800000
total 14600000
flag: KCSC{fake_flag}
```
