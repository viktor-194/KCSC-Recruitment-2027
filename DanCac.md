# Đan Các
## Recon
- Bài này yêu cầu up file để nhận flag.
```py
@app.route('/upload', methods=['POST'])
def upload():
    # Every upload is a new session with its own folder.
    sid = uuid.uuid4().hex
    files_dir = os.path.join(DATA_DIR, sid, 'files')
    os.makedirs(files_dir) #/tmp/packit/<uuid4>/files

    for file in request.files.getlist('files'):
        try:
            # The file name is kept exactly as the user sent it.
            file.save(os.path.join(files_dir, file.filename)) #/tmp/packit/<uuid4>/files/<filename>
        except OSError:
            return jsonify(error='Không lưu được ' + file.filename), 400

    return jsonify(url='/s/' + sid)
```
- Ở /upload, nhận các file rồi lưu vào path `/tmp/packit/<sid>/files/<filename>`.
- sid được tạo ngẫu nhiên ở mỗi request upload và nó lưu file với tên file do user kiểm soát.
- Trả về url `/s/<sid>`.
```py
def get_session_dir(sid):
    """Return the folder of an upload, or show a 404 page if it does not exist."""
    session_dir = os.path.join(DATA_DIR, sid)
    if not sid.isalnum() or not os.path.isdir(session_dir):
        abort(404)
    return session_dir
    
@app.route('/s/<sid>/backup')
def backup(sid):
    session_dir = get_session_dir(sid)
    files_dir = os.path.join(session_dir, 'files')

    # The shell turns * into the names of the uploaded files.
    command = 'tar cf ../backup.tar *'

    # "2>&1" puts the errors in the same output, so the debug page shows them too.
    result = subprocess.run(
        command + ' 2>&1',
        shell=True, cwd=files_dir, capture_output=True, text=True,
    )

    if 'debug' in request.args:
        # A browser gets a nice page, tools like curl get plain text.
        if 'text/html' in request.headers.get('Accept', ''):
            return render_template('debug.html', sid=sid, command=command, output=result.stdout)
        return Response('$ ' + command + '\n' + result.stdout, mimetype='text/plain')

    return send_file(os.path.join(session_dir, 'backup.tar'),
                     as_attachment=True, download_name='backup.tar')
  ```
- Ở /s/<sid>/backup, gọi `get_session_dir` để tạo path từ `sid>` và kiểm tra path đó có chứa các ký tự ngoài chữ và số không, kiểm tra folder có tồn tại không.
- Biến command được gán `tar cf ../backup.tar *`, tạo 1 file backup.tar và dấu `*` ở cuối sẽ khớp với tất cả ký tự.
- Hàm `subprocess.run` dùng để thực thi lệnh bên ngoài - ở đây đang là lệnh trong biến command, trong hàm này shell đang là true - có nghĩa là chạy được các lệnh shell tùy ý, cwd chỉ định thư mục làm việc.
- Nếu có tham số `debug` và header `Accept` có giá trị `text/html` thì nó sẽ render `debug.hmtl` cùng với `sid=sid, command=command, output=result.stdout`.
- Nếu không có tham số `debug` nó sẽ cho mình tải file `backup.tar` về.
## Exploit
- Bài này đang nhận tên file trực tiếp từ user rồi lưu vào path mà hàm `subprocess.run` đang làm việc, shell đang được bật và dấu `*` trong biến command khớp với mọi ký tự.
- Hint của bài này là `wildcard` và author có gửi 1 link dẫn tới tài liệu của `man7`, khi tìm `wildcard` thì nó là 1 option sử dụng kí tự đại diện.
<img width="461" height="143" alt="image" src="https://github.com/user-attachments/assets/fc61ab12-1bc1-404c-add0-6c526a6ce01a" />

- Tiếp tục search gg thì mình tìm được trên hacktricks:
<img width="982" height="430" alt="image" src="https://github.com/user-attachments/assets/7ac171d3-a550-4e57-97d2-7c195e897b87" />

- Có nghĩa là `wildcard` ở đây là nói đến việc shell sẽ mở rộng ksy tự đại diện trước khi thực thi tệp nhị phân và nó cũng nói tới kẻ tấn công có thể làm gì ở đây.
- Mình search tìm về cách tấn công mà ở trên đã nói và thấy được trên github https://gist.github.com/dualfade/f55ff9ac0aa4adfc31c24f952e8b4e42, sử dụng `--checkpoint` và `checkpoint-action`.
- Tìm hiểu cách 2 option này hoạt động.
- <img width="634" height="252" alt="image" src="https://github.com/user-attachments/assets/8c953c5f-f3bf-45ec-9515-50b462c6e2a0" />
- <img width="1236" height="321" alt="image" src="https://github.com/user-attachments/assets/2689fcde-3c1d-40de-a764-aaad2d3f2d86" />
- Option `--checkpoint` sẽ len lịch kiểm tra trước khi ghi hoặc đọc bản ghi, mặc định là 10.
- Option `--checkpoint-action` sẽ thực hiện hành động mỗi điểm kiểm tra.
- Vậy 2 option này sẽ kết hợp với nhau để thực hiện 1 hành động - có thể thực thi được file.
- Trong repo github tìm được mình thấy có sử dụng file `.sh` thì tìm hiểu được nó chứa lệnh hệ điều hành. 
```
yushou ~
> echo "/readflag" > a.sh

yushou ~
> echo "" > '--checkpoint-action=exec=sh a.sh'

yushou ~
> echo "" > '--checkpoint=1'
```
- Tạo 3 file, 2 file có tên là option mình để rỗng vì khi chạy tar nó được coi là option nên không quan trọng nội dung, file a.sh có nội dung là `/readflag` dùng để chạy file `/readflag`.
- Khi file bắt đầu bằng `--`, nếu nó được thêm vào `tar` nó sẽ được tính là option không phải file -> `--checkpoint` chạy kéo theo `--checkpoint-action` chạy -> thực thi file `a.sh` bên trong là lệnh đọc `/readflag` 1 file nhị phân sau khi `/readflag.c` được biên dịch khi build docker.
- Up cả 3 file lên cùng 1 lúc rồi truy cập `/s/<sid>/backup?debug` để nhận kết quả.
<img width="1321" height="652" alt="image" src="https://github.com/user-attachments/assets/5b76ec37-292a-476e-abe8-61fd6137e0c7" />
