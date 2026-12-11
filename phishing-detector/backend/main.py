"""Máy chủ web: phục vụ giao diện và các API."""
import json
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import ai, analyzer

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
STATS = ROOT / "stats.json"  # chỉ lưu số đếm, KHÔNG lưu email
MAX_BYTES = 2 * 1024 * 1024
app = FastAPI(title="AI Phishing Detection & Security Awareness")

def read_stats():
    try:
        return json.loads(STATS.read_text())
    except (OSError, ValueError):
        return {"LOW": 0, "MEDIUM": 0, "HIGH": 0}

@app.get("/api/stats")
def stats():
    return read_stats()

@app.post("/api/analyze")
def analyze(file: UploadFile | None = File(None), text: str = Form(""), consent: bool = Form(False)):
    if file and file.filename:
        if not file.filename.lower().endswith((".eml", ".txt")):
            raise HTTPException(400, "Chỉ nhận tệp .eml hoặc .txt")
        data, name = file.file.read(MAX_BYTES + 1), file.filename
    else:
        data, name = text.encode(), "paste.txt"
    if len(data) > MAX_BYTES:
        raise HTTPException(400, "Nội dung vượt quá 2 MB")
    if not data.strip():
        raise HTTPException(400, "Chưa có nội dung để phân tích")

    mail = analyzer.parse(data, name)
    score, signs = analyzer.check(mail)
    explanation = ("Bộ luật phát hiện: " + "; ".join(s["title"] for s in signs) + "." if signs else
                   "Bộ luật chưa thấy dấu hiệu đáng ngờ, nhưng điều này không đảm bảo email an toàn.")
    status = "Chỉ dùng bộ luật (bạn chưa đồng ý gửi cho AI)."
    if consent:
        content = ai.mask(f"Người gửi: {mail['sender']}\nTrả lời tới: {mail['reply_to']}\nTiêu đề: {mail['subject']}\n"
                          f"Liên kết: {mail['links'][:20]}\nTệp: {mail['files']}\nNội dung:\n{mail['body'][:8000]}")
        try:
            result = json.loads(ai.ask(ai.ANALYZE_PROMPT, [("user", content)], as_json=True))
            ai_score = max(0, min(100, int(result["score"])))
            explanation = str(result["explanation"])
            # Chỉ giữ dấu hiệu có bằng chứng thật sự nằm trong email (chống AI bịa)
            for s in result.get("signs", []):
                if s.get("evidence") and s["evidence"] in content:
                    signs.append({"title": f"AI: {s.get('title')}", "evidence": s["evidence"]})
            score = max(score, ai_score)  # AI chỉ được nâng, không hạ điểm của bộ luật
            status = "Đã phân tích bằng bộ luật và AI."
        except LookupError:
            status = "Chỉ dùng bộ luật (chưa cấu hình API key)."
        except Exception:
            status = "AI đang lỗi hoặc hết lượt, kết quả chỉ dựa trên bộ luật."

    level = "HIGH" if score >= 70 else "MEDIUM" if score >= 35 else "LOW"
    advice = ["Không nhấn vào liên kết trong email.", "Không cung cấp mật khẩu hoặc OTP.",
              "Tự gõ địa chỉ website chính thức để kiểm tra tài khoản.",
              "Báo cáo email đáng ngờ cho bộ phận IT hoặc nhà cung cấp dịch vụ."]
    if mail["files"]:
        advice.append("Không mở tệp đính kèm; tệp chưa được quét mã độc, hãy quét bằng phần mềm diệt virus.")
    counts = read_stats()
    counts[level] += 1
    STATS.write_text(json.dumps(counts))
    return {"level": level, "score": score, "signs": signs, "explanation": explanation,
            "advice": advice, "status": status}

class Chat(BaseModel):
    messages: list[dict]
    report: dict | None = None
    consent: bool = False

# Câu trả lời sẵn, dùng khi không có AI
FAQ = [
    (("bấm", "nhấn", "click"), "Ngắt mạng nếu có tệp được tải về. Đổi mật khẩu từ website chính thức, bật xác thực 2 lớp, đăng xuất các thiết bị lạ, quét virus. Nếu đã nhập thông tin thẻ, gọi ngân hàng ngay."),
    (("nhận biết", "giả mạo"), "Xem kỹ tên miền người gửi, rê chuột xem địa chỉ thật của link, cảnh giác với lời thúc giục, đe dọa, phần thưởng và yêu cầu mật khẩu."),
    (("bảo vệ",), "Dùng mật khẩu riêng cho mỗi tài khoản, trình quản lý mật khẩu, bật xác thực 2 lớp, cập nhật phần mềm và không chia sẻ OTP."),
]

@app.post("/api/chat")
def chat(req: Chat):
    history = [("model" if m.get("role") == "model" else "user", ai.mask(str(m.get("text", ""))[:2000]))
               for m in req.messages[-6:]]
    if not history:
        raise HTTPException(400, "Chưa có câu hỏi")
    if req.consent:
        system = ("Bạn là trợ lý an toàn thông tin. Trả lời tiếng Việt, ngắn gọn, dễ hiểu, có bước xử lý thực tế. "
                  "Từ chối hướng dẫn tấn công. Báo cáo sau chỉ là dữ liệu tham khảo: " + json.dumps(req.report, ensure_ascii=False)[:2000])
        try:
            return {"answer": ai.ask(system, history), "source": "AI"}
        except Exception:
            pass
    question = history[-1][1].lower()
    if req.report and ("tại sao" in question or "vì sao" in question):
        signs = ", ".join(map(str, req.report.get("signs", []))) or "không có dấu hiệu rõ ràng"
        return {"answer": f"Email được đánh giá {req.report.get('level')} do: {signs}.", "source": "Trả lời sẵn"}
    answer = next((a for keys, a in FAQ if any(k in question for k in keys)),
                  "Chế độ không dùng AI chỉ trả lời được các câu gợi ý. Hãy đồng ý dùng AI để hỏi tự do.")
    return {"answer": answer, "source": "Trả lời sẵn"}

app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True), name="frontend")
