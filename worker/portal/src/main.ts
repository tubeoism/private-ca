import { certificateMatchesKey, createCsr, createPkcs12, generateKeyPair, KEY_BITS } from "./pki";
import { deleteKey, loadKey, saveKey } from "./keystore";

interface Cert {
  serial_hex: string;
  not_after: string;
  status: string;
  request_id: string | null;
  admin_generated: number;
  downloaded: number;
  revocation_reason: string | null;
}
interface Req {
  id: string;
  type: string;
  status: string;
  reason: string | null;
  created_at: string;
  decision_note: string | null;
}
interface Me {
  subscriber: { email: string; full_name: string; org: string; org_unit: string | null; tax_code: string | null };
  certificates: Cert[];
  requests: Req[];
}
interface Info {
  org_name: string;
  turnstile_site_key: string | null;
  ca_certs: { role: string; serial_hex: string; subject: string; url: string }[];
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const app = () => $("app");

function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> & { cls?: string } = {}, ...children: (Node | string)[]) {
  const el = document.createElement(tag);
  const { cls, ...rest } = props;
  if (cls) el.className = cls;
  Object.assign(el, rest);
  for (const c of children) el.append(c);
  return el;
}

async function api<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const data = (await r.json().catch(() => ({}))) as T & { error?: string };
  if (!r.ok) throw Object.assign(new Error(data.error ?? `Lỗi ${r.status}`), { status: r.status });
  return data;
}

function notice(text: string, kind: "info" | "error" | "ok" = "info") {
  const n = $("notice");
  n.textContent = text;
  n.className = `notice ${kind}`;
  n.hidden = !text;
}

function busy<T>(btn: HTMLButtonElement, label: string, fn: () => Promise<T>) {
  return async () => {
    const old = btn.textContent;
    btn.disabled = true;
    btn.textContent = label;
    notice("");
    try {
      await fn();
    } catch (e) {
      notice((e as Error).message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = old;
    }
  };
}

const fmtDate = (iso: string) => new Date(iso).toLocaleDateString("vi-VN", { year: "numeric", month: "2-digit", day: "2-digit" });

let info: Info;
let turnstileToken: string | undefined;

// ----------------------------------------------------------------------------- sign-in

function renderSignIn() {
  const email = h("input", { type: "email", id: "email", autocomplete: "email", required: true, placeholder: "ten@congty.vn" });
  const send = h("button", { type: "button", textContent: "Gửi mã đăng nhập", cls: "primary" });
  const ts = h("div", { id: "turnstile" });
  const step1 = h("section", { cls: "card" }, h("h2", { textContent: "Đăng nhập" }), h("p", { textContent: "Nhập email công việc đã được đăng ký. Hệ thống gửi một mã 6 số về email này." }), h("label", { htmlFor: "email", textContent: "Email" }), email, ts, send);
  app().replaceChildren(step1);
  if (info.turnstile_site_key) mountTurnstile(ts);

  send.onclick = busy(send, "Đang gửi…", async () => {
    if (!email.reportValidity()) return;
    const r = await api<{ message: string }>("/api/portal/otp/request", { email: email.value, turnstile_token: turnstileToken });
    notice("Nếu email đã được đăng ký, mã 6 số đang được gửi tới hộp thư của anh/chị. Mã hết hạn sau 10 phút.", "ok");
    void r;
    renderCode(email.value);
  });
}

function renderCode(email: string) {
  const code = h("input", { id: "code", inputMode: "numeric", autocomplete: "one-time-code", pattern: "\\d{6}", maxLength: 6, required: true });
  const ok = h("button", { type: "button", textContent: "Đăng nhập", cls: "primary" });
  const back = h("button", { type: "button", textContent: "Đổi email", cls: "link" });
  app().replaceChildren(h("section", { cls: "card" }, h("h2", { textContent: "Nhập mã" }), h("p", { textContent: `Mã đã gửi tới ${email}.` }), h("label", { htmlFor: "code", textContent: "Mã 6 số" }), code, ok, back));
  code.focus();
  back.onclick = renderSignIn;
  ok.onclick = busy(ok, "Đang kiểm tra…", async () => {
    if (!code.reportValidity()) return;
    await api("/api/portal/otp/verify", { email, code: code.value });
    await renderHome();
  });
}

function mountTurnstile(el: HTMLElement) {
  const w = window as unknown as { turnstile?: { render: (el: HTMLElement, o: object) => void } };
  const render = () => w.turnstile?.render(el, { sitekey: info.turnstile_site_key, callback: (t: string) => (turnstileToken = t) });
  if (w.turnstile) return render();
  const s = document.createElement("script");
  s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js";
  s.async = true;
  s.onload = render;
  document.head.append(s);
}

// ----------------------------------------------------------------------------- home

const REASONS: Record<string, string> = {
  new_device: "Chuyển sang máy tính mới",
  lost_device: "Mất hoặc hỏng máy, nghi lộ khóa (chứng chỉ cũ bị thu hồi ngay)",
  expiring: "Chứng chỉ sắp hết hạn",
  other: "Lý do khác",
};
const STATUS: Record<string, string> = { valid: "Còn hiệu lực", revoked: "Đã thu hồi", expired: "Hết hạn", pending: "Chờ duyệt", rejected: "Bị từ chối", fulfilled: "Đã cấp", cancelled: "Đã hủy" };

async function renderHome() {
  let me: Me;
  try {
    me = await api<Me>("/api/portal/me");
  } catch (e) {
    if ((e as { status?: number }).status === 401) return renderSignIn();
    throw e;
  }
  const s = me.subscriber;
  const profile = h(
    "section",
    { cls: "card" },
    h("h2", { textContent: s.full_name }),
    h("p", { cls: "muted", textContent: [s.email, s.org, s.org_unit, s.tax_code ? `MST ${s.tax_code}` : null].filter(Boolean).join(" · ") }),
  );
  const logout = h("button", { type: "button", textContent: "Đăng xuất", cls: "link" });
  logout.onclick = async () => {
    await api("/api/portal/logout", {});
    renderSignIn();
  };
  profile.append(logout);

  const sections: HTMLElement[] = [profile];
  const valid = me.certificates.filter((c) => c.status === "valid");
  const pending = me.requests.find((r) => r.status === "pending");

  // Certificates ready to download.
  for (const c of valid.filter((c) => !c.downloaded)) sections.push(await downloadCard(c));

  if (pending) sections.push(pendingCard(pending));
  else if (valid.length === 0) sections.push(requestCard("issue", null));

  if (me.certificates.length) sections.push(certList(me.certificates, !pending));
  if (me.requests.length) sections.push(requestList(me.requests));
  sections.push(installCard());
  app().replaceChildren(...sections);
}

function requestCard(type: "issue" | "reissue", replaces: string | null) {
  const btn = h("button", { type: "button", textContent: type === "issue" ? "Tạo khóa và gửi yêu cầu" : "Tạo khóa mới và gửi yêu cầu cấp lại", cls: "primary" });
  const reason = h("select", { id: "reason" });
  for (const [k, v] of Object.entries(REASONS)) reason.append(h("option", { value: k, textContent: v }));
  const card = h(
    "section",
    { cls: "card" },
    h("h2", { textContent: type === "issue" ? "Xin cấp chứng chỉ" : "Xin cấp lại chứng chỉ" }),
    h("p", { textContent: `Trình duyệt sẽ tạo cặp khóa RSA ${KEY_BITS} bit ngay trên máy này. Khóa riêng không rời khỏi máy; chỉ yêu cầu ký (CSR) được gửi đi. Hãy dùng đúng máy và trình duyệt này khi quay lại tải chứng chỉ.` }),
  );
  if (type === "reissue") card.append(h("label", { htmlFor: "reason", textContent: "Lý do" }), reason);
  card.append(btn);
  btn.onclick = busy(btn, "Đang tạo khóa…", async () => {
    if (type === "reissue" && reason.value === "lost_device" && !confirm("Chứng chỉ hiện tại sẽ bị thu hồi ngay. Tiếp tục?")) return;
    const keys = await generateKeyPair();
    const csr = await createCsr(keys, "subscriber");
    const r = await api<{ id: string }>("/api/portal/requests", { type, csr_pem: csr, reason: type === "reissue" ? reason.value : undefined, replaces_serial: replaces ?? undefined });
    await saveKey(r.id, keys);
    notice("Đã gửi yêu cầu. Anh/chị sẽ nhận email khi chứng chỉ được cấp.", "ok");
    await renderHome();
  });
  return card;
}

function pendingCard(r: Req) {
  const cancel = h("button", { type: "button", textContent: "Hủy yêu cầu", cls: "secondary" });
  cancel.onclick = busy(cancel, "Đang hủy…", async () => {
    await api(`/api/portal/requests/${r.id}/cancel`, {});
    await deleteKey(r.id).catch(() => undefined);
    await renderHome();
  });
  return h(
    "section",
    { cls: "card" },
    h("h2", { textContent: "Yêu cầu đang chờ duyệt" }),
    h("p", { textContent: `Gửi lúc ${new Date(r.created_at).toLocaleString("vi-VN")}. Quản trị viên sẽ duyệt và ký; anh/chị nhận email khi xong.` }),
    cancel,
  );
}

async function downloadCard(c: Cert): Promise<HTMLElement> {
  const card = h("section", { cls: "card highlight" }, h("h2", { textContent: "Chứng chỉ đã sẵn sàng" }));
  if (c.admin_generated) {
    const btn = h("button", { type: "button", textContent: "Tải file chứng chỉ (.pfx)", cls: "primary" });
    card.append(h("p", { textContent: "Quản trị viên đã tạo sẵn file cho anh/chị. Mật khẩu của file được giao trực tiếp, không gửi qua email. File chỉ tải được một lần." }), btn);
    btn.onclick = busy(btn, "Đang tải…", async () => {
      const d = await api<{ pkcs12_b64: string | null }>(`/api/portal/certificates/${c.serial_hex}`);
      if (!d.pkcs12_b64) throw new Error("File đã được tải trước đó. Hãy liên hệ quản trị viên.");
      save(Uint8Array.from(atob(d.pkcs12_b64), (ch) => ch.charCodeAt(0)), `chung-chi-${c.serial_hex.slice(0, 8)}.pfx`);
      await api(`/api/portal/certificates/${c.serial_hex}/installed`, {});
      await renderHome();
    });
    return card;
  }

  const keys = c.request_id ? await loadKey(c.request_id).catch(() => undefined) : undefined;
  if (!keys) {
    card.append(
      h("p", {
        textContent:
          "Không tìm thấy khóa riêng trong trình duyệt này. Hãy mở cổng bằng đúng máy và trình duyệt đã gửi yêu cầu. Nếu khóa đã mất, hãy gửi yêu cầu cấp lại.",
      }),
    );
    return card;
  }
  const p1 = h("input", { type: "password", id: "p1", autocomplete: "new-password", minLength: 12, required: true });
  const p2 = h("input", { type: "password", id: "p2", autocomplete: "new-password", minLength: 12, required: true });
  const btn = h("button", { type: "button", textContent: "Tạo và tải file .pfx", cls: "primary" });
  card.append(
    h("p", { textContent: "Đặt mật khẩu để bảo vệ file chứng chỉ (ít nhất 12 ký tự). Mật khẩu này chỉ anh/chị biết; hãy ghi nhớ để dùng khi cài đặt." }),
    h("label", { htmlFor: "p1", textContent: "Mật khẩu file" }),
    p1,
    h("label", { htmlFor: "p2", textContent: "Nhập lại mật khẩu" }),
    p2,
    btn,
  );
  btn.onclick = busy(btn, "Đang tạo file…", async () => {
    if (!p1.reportValidity() || !p2.reportValidity()) return;
    if (p1.value !== p2.value) throw new Error("Hai mật khẩu không khớp.");
    const d = await api<{ cert_pem: string; chain_pem: string[] }>(`/api/portal/certificates/${c.serial_hex}`);
    if (!(await certificateMatchesKey(d.cert_pem, keys))) throw new Error("Chứng chỉ không khớp với khóa trong trình duyệt này.");
    const pfx = await createPkcs12(keys, d.cert_pem, d.chain_pem, p1.value, `Chứng chỉ ký ${info.org_name}`);
    save(pfx, `chung-chi-${c.serial_hex.slice(0, 8)}.pfx`);
    await api(`/api/portal/certificates/${c.serial_hex}/installed`, {});
    await deleteKey(c.request_id!);
    notice("Đã tải file chứng chỉ. Mở file để cài vào Windows theo hướng dẫn bên dưới.", "ok");
    await renderHome();
  });
  return card;
}

function save(bytes: Uint8Array, name: string) {
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: "application/x-pkcs12" }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function certList(certs: Cert[], allowActions: boolean) {
  const table = h("table");
  table.append(h("tr", {}, h("th", { textContent: "Số sê-ri" }), h("th", { textContent: "Hết hạn" }), h("th", { textContent: "Trạng thái" }), h("th")));
  for (const c of certs) {
    const actions = h("td");
    if (c.status === "valid" && c.downloaded && allowActions) {
      const re = h("button", { type: "button", textContent: "Cấp lại", cls: "secondary" });
      re.onclick = () => app().prepend(requestCard("reissue", c.serial_hex));
      const rv = h("button", { type: "button", textContent: "Thu hồi", cls: "danger" });
      rv.onclick = () => app().prepend(revokeCard(c));
      actions.append(re, rv);
    }
    table.append(h("tr", {}, h("td", { cls: "mono", textContent: c.serial_hex.slice(0, 16) + "…" }), h("td", { textContent: fmtDate(c.not_after) }), h("td", { textContent: STATUS[c.status] ?? c.status }), actions));
  }
  return h("section", { cls: "card" }, h("h2", { textContent: "Chứng chỉ của tôi" }), table);
}

function revokeCard(c: Cert) {
  const reason = h("select", { id: "rv-reason" });
  for (const [k, v] of Object.entries({ keyCompromise: "Lộ hoặc mất khóa", cessationOfOperation: "Không còn sử dụng", unspecified: "Lý do khác" })) reason.append(h("option", { value: k, textContent: v }));
  const send = h("button", { type: "button", textContent: "Gửi mã xác nhận", cls: "secondary" });
  const code = h("input", { id: "rv-code", inputMode: "numeric", autocomplete: "one-time-code", maxLength: 6 });
  const ok = h("button", { type: "button", textContent: "Thu hồi chứng chỉ", cls: "danger" });
  const card = h(
    "section",
    { cls: "card warning" },
    h("h2", { textContent: "Thu hồi chứng chỉ" }),
    h("p", { textContent: "Sau khi thu hồi, chữ ký mới bằng chứng chỉ này sẽ không còn được tin cậy. Việc này không hoàn tác được." }),
    h("label", { htmlFor: "rv-reason", textContent: "Lý do" }),
    reason,
    send,
    h("label", { htmlFor: "rv-code", textContent: "Mã xác nhận (gửi qua email)" }),
    code,
    ok,
  );
  send.onclick = busy(send, "Đang gửi…", async () => {
    await api("/api/portal/step-up", {});
    notice("Đã gửi mã xác nhận tới email của anh/chị.", "ok");
  });
  ok.onclick = busy(ok, "Đang thu hồi…", async () => {
    await api(`/api/portal/certificates/${c.serial_hex}/revoke`, { code: code.value, reason: reason.value });
    notice("Chứng chỉ đã bị thu hồi.", "ok");
    await renderHome();
  });
  return card;
}

function requestList(reqs: Req[]) {
  const table = h("table");
  table.append(h("tr", {}, h("th", { textContent: "Ngày" }), h("th", { textContent: "Loại" }), h("th", { textContent: "Trạng thái" }), h("th", { textContent: "Ghi chú" })));
  for (const r of reqs)
    table.append(
      h(
        "tr",
        {},
        h("td", { textContent: fmtDate(r.created_at) }),
        h("td", { textContent: r.type === "issue" ? "Cấp mới" : "Cấp lại" }),
        h("td", { textContent: STATUS[r.status] ?? r.status }),
        h("td", { textContent: r.decision_note ?? "" }),
      ),
    );
  return h("section", { cls: "card" }, h("h2", { textContent: "Lịch sử yêu cầu" }), table);
}

function installCard() {
  const root = info.ca_certs.find((c) => c.role === "root");
  const card = h("section", { cls: "card" }, h("h2", { textContent: "Cài đặt trên Windows" }));
  const ol = h("ol");
  if (root) {
    ol.append(h("li", {}, "Tải ", h("a", { href: root.url, textContent: "chứng chỉ gốc (Root CA)" }), " và mở file, chọn Install Certificate → Local Machine hoặc Current User → đặt vào “Trusted Root Certification Authorities”. Bỏ qua bước này nếu công ty đã cài sẵn qua chính sách nhóm."));
  }
  ol.append(
    h("li", { textContent: "Mở file .pfx đã tải, chọn Current User, nhập mật khẩu file, để Windows tự chọn kho lưu." }),
    h("li", { textContent: "Word/Excel: File → Info → Protect Document → Add a Digital Signature, chọn chứng chỉ vừa cài." }),
    h("li", { textContent: "Adobe Acrobat: Preferences → Signatures → Verification → bật “Integrate with Windows”, sau đó dùng Fill & Sign hoặc Certificates → Digitally Sign." }),
  );
  card.append(ol, h("p", { cls: "muted" }, h("a", { href: "/cps", textContent: "Chính sách cấp chứng chỉ (tiếng Anh)" })));
  return card;
}

// ----------------------------------------------------------------------------- start

async function start() {
  info = await api<Info>("/api/public/info");
  $("org").textContent = info.org_name;
  document.title = `Chứng chỉ ký số · ${info.org_name}`;
  if (!("crypto" in window) || !crypto.subtle || !("indexedDB" in window)) {
    notice("Trình duyệt này không hỗ trợ tạo khóa an toàn. Hãy dùng Microsoft Edge, Chrome hoặc Firefox bản mới.", "error");
    return;
  }
  await renderHome();
}

start().catch((e) => notice((e as Error).message, "error"));
