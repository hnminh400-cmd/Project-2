# AI Phishing Detection & Security Awareness

## Chạy trên Windows
    python -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt
    copy .env.example .env
    .venv\Scripts\python -m uvicorn backend.main:app --reload

macOS/Linux: dùng `python3`, `.venv/bin/python` và `cp`.
Mở http://127.0.0.1:8000

## Bật AI
Lấy key tại https://aistudio.google.com/api-keys, điền sau `GEMINI_API_KEY=` trong file `.env`, rồi tắt và chạy lại server.
Không có key thì web vẫn chạy bằng bộ luật.

## Thành phần
- backend/main.py: API, kiểm tra tệp, thống kê, chatbot
- backend/analyzer.py: đọc email và bộ luật
- backend/ai.py: che dữ liệu, gọi Gemini
- frontend/: giao diện (index.html, app.js)
- samples/: email mẫu để demo
