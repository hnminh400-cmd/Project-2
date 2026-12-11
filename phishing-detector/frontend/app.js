// Mọi dữ liệu từ email đều hiển thị bằng textContent để tránh chèn mã độc (XSS)
const $ = id => document.getElementById(id);
const el = (tag, cls, text = '') => Object.assign(document.createElement(tag), { className: cls, textContent: text });
const pages = ['home', 'analysis', 'report', 'assistant', 'about'];
let file = null, history = [], messages = [];

function route() {
  const page = pages.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'home';
  pages.forEach(p => $(p).classList.toggle('hidden', p !== page));
  document.querySelectorAll('nav a').forEach(a => a.classList.toggle('text-la', a.hash === '#' + page));
  if (page === 'home') showStats();
  if (page === 'report') showReport();
}

async function showStats() {
  const box = $('stats');
  try {
    const s = await (await fetch('/api/stats')).json();
    const total = s.LOW + s.MEDIUM + s.HIGH;
    if (!total) return box.replaceChildren(el('p', '', 'Chưa có email nào được phân tích.'));
    box.replaceChildren(el('h2', '', `Đã phân tích ${total}, đáng ngờ ${s.MEDIUM + s.HIGH}, rủi ro thấp ${s.LOW}`));
    [['LOW', 'bg-la'], ['MEDIUM', 'bg-xanh'], ['HIGH', 'bg-nguy']].forEach(([key, color]) => {
      const bar = el('div', `h-2 rounded ${color}`);
      bar.style.width = (s[key] / total * 100) + '%';
      box.append(el('p', 'mt-2 text-sm', `${key}: ${s[key]}`), bar);
    });
  } catch { box.textContent = 'Không kết nối được máy chủ.'; }
}

const getReport = () => JSON.parse(sessionStorage.getItem('report') || 'null');

function showReport() {
  const r = getReport(), box = $('result');
  if (!r) return box.replaceChildren(el('p', 'card', 'Chưa có báo cáo. Hãy phân tích một email trước.'));
  const color = { LOW: 'text-la', MEDIUM: 'text-xanh', HIGH: 'text-nguy' }[r.level];
  const card = (title, nodes) => { const c = el('div', 'card'); c.append(el('h2', '', title), ...nodes); return c; };
  box.replaceChildren(
    card(`Risk Level: ${r.level}`, [el('p', `text-5xl font-bold ${color}`, `${r.score}/100`),
      el('p', 'text-sm text-slate-400', `${r.status} Điểm là đánh giá hỗ trợ, không phải xác suất chắc chắn.`)]),
    card('Detection Results và Evidence', r.signs.length ? r.signs.map(s => {
      const d = el('div', 'mt-3 border-l-4 border-nguy pl-3');
      d.append(el('p', 'font-bold', '⚠ ' + s.title), el('p', 'text-sm break-all text-slate-300', s.evidence));
      return d;
    }) : [el('p', '', 'Không phát hiện dấu hiệu rõ ràng.')]),
    card('AI Explanation', [el('p', 'whitespace-pre-wrap', r.explanation)]),
    card('Security Recommendations', r.advice.map((a, i) => el('p', 'mt-1', `${i + 1}. ${a}`))),
    Object.assign(el('a', 'btn mt-4', 'Hỏi trợ lý về kết quả'), { href: '#assistant' })
  );
}

function pick(f) { file = f || null; if (f) $('fileName').textContent = 'Đã chọn: ' + f.name; }
$('file').onchange = e => pick(e.target.files[0]);
$('text').oninput = () => { file = null; $('file').value = ''; $('fileName').textContent = 'Kéo thả hoặc bấm để chọn tệp .eml, .txt'; };
// Chặn trình duyệt tự mở tệp khi thả nhầm ra ngoài khung
window.ondragover = window.ondrop = e => e.preventDefault();
$('drop').ondrop = e => { e.preventDefault(); pick(e.dataTransfer.files[0]); };

$('run').onclick = async () => {
  const form = new FormData();
  if (file) form.append('file', file); else form.append('text', $('text').value);
  form.append('consent', $('consent').checked);
  $('error').textContent = ''; $('run').disabled = true; $('run').textContent = 'Đang phân tích...';
  try {
    const res = await fetch('/api/analyze', { method: 'POST', body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Dữ liệu không hợp lệ');
    sessionStorage.setItem('report', JSON.stringify(data));
    location.hash = 'report';
  } catch (err) { $('error').textContent = 'Không phân tích được: ' + err.message; }
  $('run').disabled = false; $('run').textContent = 'Phân tích';
};

async function send(question) {
  if (!question.trim()) return;
  messages.push({ role: 'user', text: question });
  $('chat').append(el('p', 'mt-3 text-xanh', 'Bạn: ' + question));
  $('question').value = '';
  const r = getReport();
  try {
    const res = await fetch('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages: messages.slice(-6), consent: $('chatConsent').checked,
        report: r && { level: r.level, score: r.score, signs: r.signs.map(s => s.title) } }) });
    if (!res.ok) throw new Error();
    const data = await res.json();
    messages.push({ role: 'model', text: data.answer });
    $('chat').append(el('p', 'mt-2 whitespace-pre-wrap', `${data.source}: ${data.answer}`));
  } catch { $('chat').append(el('p', 'mt-2 text-nguy', 'Không gửi được câu hỏi, hãy thử lại.')); }
}

['Tại sao email này bị đánh giá là Phishing?', 'Làm thế nào để nhận biết email giả mạo?',
 'Nếu tôi đã nhấn vào liên kết thì cần làm gì?', 'Làm thế nào để bảo vệ tài khoản của mình?'].forEach(q => {
  const b = el('button', 'rounded-md border border-slate-600 px-3 py-1 text-sm', q);
  b.onclick = () => send(q);
  $('suggest').append(b);
});
$('send').onclick = () => send($('question').value);
$('question').onkeydown = e => { if (e.key === 'Enter') send(e.target.value); };
window.onhashchange = route;
route();
