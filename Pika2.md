# Pika2
## Bài này trong giải mình chỉ làm được Part 1 và sắp ra flag ở Part 2:)), còn Part 3 là sau giải mình mới làm được.
## Recon
- Bài này flag bị cắt ra làm 3 phần và được lấy qua 3 cách khác nhau.
### 1. /freeflag
```py
@app.route("/freeflag")
def index():
    secret = request.args.get("secret", None)

    if secret is None:
        return "Please provide a secret key!"

    session["flag"] = app.config["FLAG1"]
    if secret == app.config["SECRET_KEY"]:
        return session["flag"]
    else:
        return "Incorrect secret key!"
```
- Ở route này nó nhận secret qua tham số secret và flag_1 sẽ được gán cho `session['flag']`.
- So sánh secret với `secret_key`-được tạo ở server bằng `app.config["SECRET_KEY"] = os.urandom(42)` -> không thể brute-force.
- Nếu đúng trả về `session['flag']`.

### 2. /login và /admin
```py
@app.route("/login")
def login():
    username = request.args.get("username", None)
    password = request.args.get("password", None)
    if username is None or password is None:
        return "Please provide username and password!"

    
    user = db.get_user(username)
    if user is None:
        return "User not found", 403

    hashed_password = hashlib.md5(password.encode()).hexdigest()
    if user[1] == hashed_password:
        session["username"] = user[0]
        return "Login successful!"
    else:
        return "Incorrect password!", 403


@app.route("/admin")
def admin():
    if session.get("username") != "admin":
        headers = {"Vary": "Accept"}
        if request.accept_mimetypes.best_match(("text/plain", "text/html")) == "text/html":
            return render_template("access.html"), 403, headers
        return "You are not admin!", 403, headers

    return render_template("admin.html", flag=app.config["FLAG2"], memes=MEMES)

```
- Để lấy được flag_2 thì session phải là admin, vậy phải cần login trước bằng tài khoản admin thì mới lấy đưcoj flag.
- Ở /login nó nhận `username` và `password`, sau đó tìm tài khoản bằng `username` qua hàm `get_user`.
- Nếu tài khoản tồn tại và password đúng với tài khoản -> login thành công, nhưng ở đây mình không có password của admin vì nó được tạo random 128 byte và hash bằng md5.
- Hàm `get_user`:
```py
def get_user(username: str):
    conn = sqlite3.connect("database.db")
    c = conn.cursor()
    c.execute(f"""SELECT * FROM users WHERE username=("{username}")""")
    res = c.fetchone()
    conn.close()
    return res
  ```
  - Dây là hàm dùng để lấy tài khoản và nó bị SQLi khi nối trực tiếp username vào query -> cách để login vào tài khoản của admin mà không cần biết passoword là gì.

### 3. /admin/resize
```py
@app.post("/admin/resize")
def resize():
    if session.get("username") != "admin":
        return "You are not admin!", 403

    sample = MEMES.get(request.form.get("meme_id"))
    if sample is None:
        return "Choose a sample image", 400

    size = request.form.get("size", "")
    if len(size) > 9:
        return "Size must be 9 characters or fewer", 400

    dimensions = size.split(";", 1)[0]
    if not re.fullmatch(r"[0-9]+x[0-9]+", dimensions):
        return "Use WIDTHxHEIGHT", 400

    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "resized.png"
        command = shlex.join(
            [sys.executable, str(RESIZE_SCRIPT), str(MEME_DIR / sample["filename"]), str(output)]
        ) + f" {size}"
        try:
            result = subprocess.run(
                command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10
            )
        except subprocess.TimeoutExpired:
            return "Command timed out", 408

        if result.stdout:
            return Response(result.stdout, mimetype="text/plain")
        if not output.exists():
            return "Resize failed", 400
        return send_file(BytesIO(output.read_bytes()), as_attachment=True, download_name="resized.png")
```
- Ở route này nó nhận `meme_id`, `size`. `meme_id` chỉ check có tồn tại hay không còn `size` được check độ dài - không được lớn hơn 9; được tách ra thành 2 phần trước và sau dấu `;` bằng `split(';',1)`.
- Sau khi split nó lấy phần phía trước `;` để check định dạng bằng regex `[0-9]+x[0-9]+`-<0-9>x<0-9>, ví dụ: 1x1, 1x12,..
- Đoạn
```py
  command = shlex.join(
            [sys.executable, str(RESIZE_SCRIPT), str(MEME_DIR / sample["filename"]), str(output)]
        ) + f" {size}"
```
- Nó dùng shlex.join để thực hiện ghép chuỗi các phần tử bên trong list, những phần tử này xử lý an toàn bằng escape.
<img width="453" height="167" alt="image" src="https://github.com/user-attachments/assets/64854283-6cc7-41f4-a09d-0076b748862f" />

- Nhưng ở đây `size` lại được nối vào command sau khi đã thực hiện shlex.join, nên nó không bị xử lý như những phần tử bên trong list.
```py
result = subprocess.run(
                command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10
            )
```
- command được đưa vào `subprocess.run` để chạy shell -> có thể thực hiện command injection qua biến `size` đã được nối vào.
## Exploit
### Part 1
- /freeflag sẽ trả về `session['flag']` khi `secret==app.config['SECRET_KEY']`, nhưng trước khi so sánh thì nó đã gán `app.config['flag']` cho `session['flag']`.
- Do gán trước khi so sánh nên dù secret có sai thì session.['flag'] đã chức flag trong đó -> chỉ cần thực hiện request thì trong response sẽ có session chứa flag.
<img width="1362" height="775" alt="image" src="https://github.com/user-attachments/assets/72f1c840-1326-4d6b-bd69-26f79d606362" />

- Gửi session lên jwt.io để nó decode phần base64, vì flag sẽ nằm trong payload nên nó chỉ được encode base64.
<img width="1318" height="355" alt="image" src="https://github.com/user-attachments/assets/0d54e618-6d1a-4d14-8bf3-44c329f248c2" />

### Part 2
- Ở đây sẽ khai thác SQLi trong /login.
- Câu query có cấu trúc: `SELECT * FROM users WHERE username=("{username}")` -> payload sẽ là `") union select username, 'c4ca4238a0b923820dcc509a6f75849b' from users-- -`.
- Gửi /login?username=") union select username, 'c4ca4238a0b923820dcc509a6f75849b' from users-- -&password=1 
- Payload này hoạt động như sau: `")` dùng để thoát khỏi chuỗi và làm cho câu select đầu tiên trả về none; câu union phía sau sẽ trả về tên admin được lưu trong users và chuỗi `c4ca4238a0b923820dcc509a6f75849b` là số `1` được hash từ md5.
- Phải để câu select đầu trả về none vì hàm `get_user` đang dùng `fetchone`-trả về 1 dòng đầu tiên.
```py
hashed_password = hashlib.md5(password.encode()).hexdigest()
    if user[1] == hashed_password:
```
- Đoạn này kiểm tra password lấy từ `get_user` trả về so sánh với input được hash md5. Ban đầu do không đọc kỹ chỗ này nên mình đã hỏi author 1 câu khá xàm:((
<img width="1911" height="262" alt="image" src="https://github.com/user-attachments/assets/4a29e7f8-55cf-4709-a6bf-ea838210d0fc" />

- Sau khi login thành công truy cập /admin nhận flag_2.
<img width="959" height="476" alt="image" src="https://github.com/user-attachments/assets/f963643f-b16b-438b-b939-679ecca0cfb0" />

### Part 3
- Ở phần này lỗi nằm ở chỗ nối `size` vào command mà không xử lý an toàn. Chỉ check độ dài và kiểm tra định dạng trước `;`, ngoài ra còn kiểm tra `width` và `height` nằm trong 1-2048 ở file `resize_image.py` khi chạy shell.
- Và flag_3 được lưu trong /flag với quyền 400 - owner chỉ có quyền đọc.
- Payload ban đầu:  `1x1; /f*`, đủ để bypass len và `/f*` sẽ tìm folder/file bắt đầu bằng chữ `f`, nhưgn vì chỉ có quyền đọc nên là không được vì kiểu đó nó sẽ thực thi.
- Mình hỏi author thì author hint là `nếu dùng lệnh đọc như cat thì nó sẽ đọc`, thì sau 1 lúc mình search gg tìm hiểu về shell thì thấy được dấu `.`
<img width="914" height="231" alt="image" src="https://github.com/user-attachments/assets/c1b13d10-9ac0-4f1f-8501-6ab9b480c567" />

- Dấu `.` sẽ tìm file để đọc rồi thực thi lệnh bên trong file và khi mình gửi `1x1;. /f*` nó in ra thông báo lỗi kèm theo flag_3, chắc là vì nội dung của file không phải syntax của shell nên nó không thực thi được và in ra lỗi.
<img width="1357" height="805" alt="image" src="https://github.com/user-attachments/assets/9a365544-fdb1-4c35-8446-4359544a6029" />




