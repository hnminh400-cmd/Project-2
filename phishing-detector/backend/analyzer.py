"""Đọc email và tìm dấu hiệu lừa đảo bằng bộ luật. Không mở link, không chạy tệp."""
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# (tên dấu hiệu, điểm, mẫu cần tìm)
TEXT_RULES = [
    ("Tạo cảm giác khẩn cấp", 25, r"\burgent|immediately|(with)?in \d+ hours|khẩn cấp|ngay lập tức|trong (vòng )?\d+ giờ"),
    ("Yêu cầu mật khẩu, OTP hoặc thông tin cá nhân", 30, r"password|verify your|\botp\b|credit card|mật khẩu|mã xác (thực|minh)|số thẻ|căn cước|xác minh tài khoản"),
    ("Đe dọa khóa tài khoản", 20, r"suspend|locked|terminated|bị (khóa|khoá)|tạm (khóa|khoá)|đình chỉ"),
    ("Hứa thưởng hoặc quà bất thường", 20, r"winner|you won|\bprize|free gift|trúng thưởng|nhận thưởng|quà tặng"),
    ("Mời bấm vào liên kết", 15, r"click here|bấm vào (đây|link)|nhấn vào (đây|link)"),
]
# Thương hiệu và tên miền chính thức (có thể bổ sung thêm)
BRANDS = {"paypal": ["paypal.com"], "google": ["google.com", "google.com.vn", "googlemail.com"],
          "microsoft": ["microsoft.com"], "apple": ["apple.com"], "facebook": ["facebook.com", "facebookmail.com"],
          "vietcombank": ["vietcombank.com.vn"], "momo": ["momo.vn"], "shopee": ["shopee.vn"]}

class HtmlReader(HTMLParser):
    """Lấy chữ và các link (chữ hiển thị, địa chỉ thật) từ email HTML."""
    def __init__(self):
        super().__init__()
        self.text, self.links, self.href, self.label, self.skip = [], [], None, "", False

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skip = True
        if tag == "a":
            self.href, self.label = dict(attrs).get("href") or "", ""

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = False
        if tag == "a" and self.href is not None:
            self.links.append((self.label.strip(), self.href))
            self.href = None

    def handle_data(self, data):
        if not self.skip:
            self.text.append(data)
            if self.href is not None:
                self.label += data

def parse(data: bytes, filename: str) -> dict:
    mail = {"sender": "", "reply_to": "", "subject": "", "body": "", "links": [], "files": []}
    if filename.lower().endswith(".eml"):
        msg = BytesParser(policy=policy.default).parsebytes(data)
        mail["sender"], mail["reply_to"] = str(msg.get("From", "")), str(msg.get("Reply-To", ""))
        mail["subject"] = str(msg.get("Subject", ""))
        for part in msg.walk():
            if part.is_multipart():
                continue
            if part.get_filename():  # tệp đính kèm: chỉ lấy tên
                mail["files"].append(part.get_filename())
            elif part.get_content_type() in ("text/plain", "text/html"):
                content = (part.get_payload(decode=True) or b"").decode(part.get_content_charset() or "utf-8", "replace")
                if part.get_content_type() == "text/html":
                    reader = HtmlReader()
                    reader.feed(content)
                    mail["links"] += reader.links
                    content = " ".join(reader.text)
                mail["body"] += content + "\n"
    else:
        mail["body"] = data.decode("utf-8", "replace")
        found = re.search(r"^(?:From|Từ):\s*(.+)$", mail["body"], re.M | re.I)
        mail["sender"] = found.group(1) if found else ""
    mail["links"] += [("", u.rstrip(".,;")) for u in re.findall(r"https?://[^\s<>\"')]+", mail["body"])]
    return mail

def is_official(domain, brand):
    return any(domain == d or domain.endswith("." + d) for d in BRANDS[brand])

def fake_brand(domain):
    words = re.split(r"[.\-]", domain.translate(str.maketrans("013", "ole")))  # paypa1 -> paypal
    return next((b for b in BRANDS if any(w.startswith(b) for w in words) and not is_official(domain, b)), None)

def check(mail: dict):
    """Trả về (điểm 0-100, danh sách dấu hiệu)."""
    found = {}
    def add(title, points, evidence):
        found.setdefault(title, {"title": title, "points": points, "evidence": evidence[:200]})

    text = mail["subject"] + "\n" + mail["body"]
    for title, points, pattern in TEXT_RULES:
        m = re.search(pattern, text, re.I)
        if m:
            add(title, points, text[max(0, m.start() - 40): m.end() + 40].strip())

    # Người gửi
    name, address = parseaddr(mail["sender"])
    domain = address.rpartition("@")[2].lower()
    if domain:
        if fake_brand(domain):
            add("Tên miền người gửi giả thương hiệu", 35, address)
        if any(b in name.lower() and not is_official(domain, b) for b in BRANDS):
            add("Tên hiển thị mạo danh tổ chức", 25, mail["sender"])
        if domain in ("gmail.com", "yahoo.com", "outlook.com") and re.search(r"bank|ngân hàng|support|admin|security", name, re.I):
            add("Tổ chức lại dùng email miễn phí", 25, mail["sender"])
        reply = parseaddr(mail["reply_to"])[1].rpartition("@")[2].lower()
        if reply and reply != domain:
            add("Địa chỉ trả lời khác người gửi", 15, mail["reply_to"])

    # Liên kết: chỉ phân tích chuỗi, không truy cập
    for label, url in mail["links"]:
        try:
            parts = urlparse(url)
            host = (parts.hostname or "").lower()
        except ValueError:
            add("Liên kết sai cấu trúc", 20, url)
            continue
        safe = url.replace("http", "hxxp", 1)  # vô hiệu hóa link khi hiển thị
        if re.fullmatch(r"[\d.]+", host):
            add("Liên kết dùng địa chỉ IP", 30, safe)
        if fake_brand(host):
            add("Tên miền liên kết giả thương hiệu", 35, safe)
        if "@" in parts.netloc or "xn--" in host:
            add("Liên kết ngụy trang", 30, safe)
        if host in ("bit.ly", "tinyurl.com", "t.co"):
            add("Liên kết rút gọn che địa chỉ thật", 15, safe)
        if parts.scheme == "http":
            add("Liên kết không mã hóa (http)", 10, safe)
        shown = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", label.lower())
        if shown and host and shown.group().removeprefix("www.") != host.removeprefix("www."):
            add("Chữ hiển thị khác địa chỉ thật", 35, f"{label} -> {safe}")

    # Tệp đính kèm (hoặc tên tệp đuôi kép nhắc trong nội dung)
    for f in mail["files"] + re.findall(r"\b[\w-]+\.(?:pdf|docx?|jpg)\.(?:exe|scr|js)\b", text, re.I):
        ext = f.lower().rsplit(".", 1)[-1]
        if ext in ("exe", "scr", "js", "vbs", "bat", "cmd", "msi", "jar", "ps1", "lnk", "iso", "apk", "hta", "html"):
            add("Tệp đính kèm có đuôi nguy hiểm", 40, f)
        elif ext in ("docm", "xlsm", "zip", "rar"):
            add("Tệp đính kèm cần thận trọng", 20, f)

    signs = list(found.values())
    return min(100, sum(s["points"] for s in signs)), signs
