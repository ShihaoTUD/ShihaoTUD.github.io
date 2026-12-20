/* =========================================================
   Private pages (Book Share, Life Journey)
   - Content is stored encrypted (AES-GCM, key from password via PBKDF2)
     in data/<kind>.enc.json. Without the password nobody can read it.
   - After unlocking, entries can be added / edited / deleted in the page.
   - "Save" re-encrypts the data in the browser and commits it to GitHub
     using a personal access token that stays in this browser only.
   ========================================================= */
(function () {
    "use strict";

    var REPO = "ShihaoTUD/ShihaoTUD.github.io";
    var BRANCH = "main";
    var root = document.getElementById("private-app");
    var KIND = root.getAttribute("data-kind");          // "books" | "life"
    var DATA_PATH = "data/" + KIND + ".enc.json";
    var LS_KEY = "pv_key_" + KIND;
    var LS_TOKEN = "pv_gh_token";
    var ITER = 310000;

    var state = { key: null, salt: null, entries: [], places: [], dirty: false };

    // ---------------- helpers ----------------
    var enc = new TextEncoder(), dec = new TextDecoder();
    function b64(buf) {
        var s = "", a = new Uint8Array(buf);
        for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
        return btoa(s);
    }
    function unb64(str) {
        var s = atob(str), a = new Uint8Array(s.length);
        for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
        return a;
    }
    function esc(t) {
        return String(t == null ? "" : t).replace(/[&<>"']/g, function (c) {
            return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
        });
    }
    function paras(t) {
        return String(t || "").split(/\n\s*\n|\n/).map(function (p) { return p.trim(); })
            .filter(Boolean).map(function (p) { return "<p>" + esc(p) + "</p>"; }).join("");
    }
    function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 7); }
    function $(sel, el) { return (el || document).querySelector(sel); }
    function today() {
        var d = new Date();
        return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
    }
    var MONTHS = ["January", "February", "March", "April", "May", "June", "July",
                  "August", "September", "October", "November", "December"];

    // ---------------- crypto ----------------
    function deriveKey(password, salt) {
        return crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"])
            .then(function (base) {
                return crypto.subtle.deriveKey(
                    { name: "PBKDF2", salt: salt, iterations: ITER, hash: "SHA-256" },
                    base, { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
            });
    }
    function decryptFile(file, key) {
        return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(file.iv) }, key, unb64(file.data))
            .then(function (buf) { return JSON.parse(dec.decode(buf)); });
    }
    function encryptData(obj) {
        var iv = crypto.getRandomValues(new Uint8Array(12));
        return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, state.key, enc.encode(JSON.stringify(obj)))
            .then(function (ct) {
                return JSON.stringify({ v: 1, kdf: "PBKDF2-SHA256", iter: ITER,
                    salt: b64(state.salt), iv: b64(iv), data: b64(ct) }, null, 1);
            });
    }

    // ---------------- loading ----------------
    var fileCache = null;
    function loadFile() {
        if (fileCache) return Promise.resolve(fileCache);
        function fromPages() {
            return fetch(DATA_PATH + "?t=" + Date.now(), { cache: "no-store" })
                .then(function (r) { if (!r.ok) throw new Error("data file missing"); return r.json(); });
        }
        // With a token, read straight from GitHub: always the newest version
        // (the public site can lag a few minutes behind after a save).
        var p = getToken()
            ? fetch("https://api.github.com/repos/" + REPO + "/contents/" + DATA_PATH + "?ref=" + BRANCH + "&t=" + Date.now(),
                    { headers: { "Authorization": "Bearer " + getToken(), "Accept": "application/vnd.github.raw" }, cache: "no-store" })
                .then(function (r) { if (!r.ok) throw new Error("api"); return r.json(); })
                .catch(fromPages)
            : fromPages();
        return p.then(function (f) { fileCache = f; return f; });
    }

    // ---------------- local draft (never lose writing) ----------------
    var LS_DRAFT = "pv_draft_" + KIND;
    function saveDraft() {
        if (!state.key) return;
        encryptData({ entries: state.entries, places: state.places, updated: Date.now() }).then(function (txt) {
            try { localStorage.setItem(LS_DRAFT, txt); } catch (e) {}
        });
    }
    function clearDraft() { try { localStorage.removeItem(LS_DRAFT); } catch (e) {} }
    function restoreDraft(remoteUpdated) {
        var raw; try { raw = localStorage.getItem(LS_DRAFT); } catch (e) { raw = null; }
        if (!raw) return Promise.resolve(false);
        var f; try { f = JSON.parse(raw); } catch (e) { clearDraft(); return Promise.resolve(false); }
        return decryptFile(f, state.key).then(function (d) {
            if ((d.updated || 0) <= (remoteUpdated || 0)) { clearDraft(); return false; }
            state.entries = d.entries || []; state.places = d.places || [];
            state.dirty = true;
            return true;
        }).catch(function () { return false; });
    }

    function unlockWithPassword(pw, remember) {
        return loadFile().then(function (file) {
            var salt = unb64(file.salt);
            return deriveKey(pw, salt).then(function (key) {
                return decryptFile(file, key).then(function (data) {
                    state.key = key; state.salt = salt; state.entries = data.entries || []; state.places = data.places || []; state.remoteUpdated = data.updated || 0;
                    if (remember) {
                        crypto.subtle.exportKey("raw", key).then(function (raw) {
                            try { localStorage.setItem(LS_KEY, JSON.stringify({ k: b64(raw), s: file.salt })); } catch (e) {}
                        });
                    }
                });
            });
        });
    }

    function tryRemembered() {
        var saved;
        try { saved = JSON.parse(localStorage.getItem(LS_KEY) || "null"); } catch (e) { saved = null; }
        if (!saved) return Promise.reject();
        return loadFile().then(function (file) {
            if (file.salt !== saved.s) throw new Error("salt changed");
            return crypto.subtle.importKey("raw", unb64(saved.k), "AES-GCM", true, ["encrypt", "decrypt"])
                .then(function (key) {
                    return decryptFile(file, key).then(function (data) {
                        state.key = key; state.salt = unb64(file.salt); state.entries = data.entries || []; state.places = data.places || []; state.remoteUpdated = data.updated || 0;
                    });
                });
        }).catch(function (e) { try { localStorage.removeItem(LS_KEY); } catch (x) {} throw e; });
    }

    // ---------------- lock screen ----------------
    function showLock(msg) {
        root.innerHTML =
            '<div class="lock-box">' +
            '  <div class="lock-icon">🔒</div>' +
            '  <h2>Private page</h2>' +
            '  <p>This page is private. 这是私人页面，请输入密码。</p>' +
            '  <form id="pv-unlock">' +
            '    <input type="password" id="pv-pw" placeholder="Password / 密码" autocomplete="current-password" required>' +
            '    <label class="pv-check"><input type="checkbox" id="pv-remember"> Remember on this device / 在此设备上记住</label>' +
            '    <button type="submit" class="btn btn-primary">Unlock / 解锁</button>' +
            '    <div class="pv-msg">' + (msg || "") + '</div>' +
            '  </form>' +
            '</div>';
        $("#pv-pw").focus();
        $("#pv-unlock").addEventListener("submit", function (e) {
            e.preventDefault();
            var btn = $("#pv-unlock button");
            btn.disabled = true; btn.textContent = "Unlocking… / 解锁中…";
            unlockWithPassword($("#pv-pw").value, $("#pv-remember").checked)
                .then(afterUnlock)
                .catch(function () { showLock("Wrong password / 密码错误"); });
        });
    }

    // ---------------- toolbar ----------------
    function toolbar() {
        return '<div class="pv-toolbar">' +
            '<button class="btn btn-primary" data-act="new">＋ ' + (KIND === "books" ? "New book / 新增书籍" : KIND === "goals" ? "New goal / 新增目标" : "New entry / 新增记录") + '</button>' +
            '<span class="pv-status">' + (state.dirty ? "● 有未保存的修改" : "") + '</span>' +
            '<span class="pv-spacer"></span>' +
            (state.dirty ? '<button class="btn btn-save" data-act="save">Save / 保存到网站</button>' : '') +
            '<button class="btn btn-ghost" data-act="settings" title="Settings">⚙︎</button>' +
            '<button class="btn btn-ghost" data-act="lock">Lock / 锁定</button>' +
            '</div>';
    }

    // ---------------- render: books ----------------
    function renderBooks() {
        var list = state.entries;
        var h = '<ul class="book-index">';
        list.forEach(function (b) {
            h += '<li><a href="#b-' + esc(b.id) + '">' + esc(b.title) + '</a><span class="meta">' +
                esc(b.author) + (b.readDate ? " · " + esc(b.readDate) : "") + '</span></li>';
        });
        h += '</ul>';
        if (!list.length) h += '<p class="todo">还没有读书笔记，点击“新增书籍”开始写吧。</p>';
        list.forEach(function (b) {
            h += '<div class="book" id="b-' + esc(b.id) + '">' +
                '<div class="entry-actions"><button class="btn btn-small" data-act="edit" data-id="' + esc(b.id) + '">Edit / 编辑</button>' +
                '<button class="btn btn-small btn-danger" data-act="del" data-id="' + esc(b.id) + '">Delete / 删除</button></div>' +
                '<h2>' + esc(b.title) + '</h2>' +
                '<div class="book-meta">' + (b.author ? '<span>' + esc(b.author) + '</span>' : '') +
                (b.readDate ? '<span>Read in ' + esc(b.readDate) + '</span>' : '') + '</div>';
            if (b.summary) h += '<div class="label">Summary · 内容简介</div><div class="summary">' + paras(b.summary) + '</div>';
            if (b.why) h += '<div class="label">Why I read it · 阅读动机</div>' + paras(b.why);
            if (b.ideas && b.ideas.length) {
                h += '<div class="label">Key ideas · 要点</div>';
                b.ideas.forEach(function (it, i) {
                    h += '<div class="idea"><div class="idea-num">' + String(i + 1).padStart(2, "0") + '</div><div>' +
                        (it.title ? '<h4>' + esc(it.title) + '</h4>' : '') +
                        (it.date ? '<div class="idea-date">' + esc(it.date) + '</div>' : '') +
                        paras(it.text) + '</div></div>';
                });
            }
            if (b.quote) h += '<div class="label">Favourite quote · 摘录</div><p class="book-quote">' + esc(b.quote) + '</p>';
            h += '<div class="label">My thoughts · 我的思考</div>' + (b.thoughts ? paras(b.thoughts) : '<p class="todo">（待补充）</p>');
            h += '</div>';
        });
        return h;
    }

    // ---------------- render: life ----------------
    function mapBlock() {
        var n = state.places.length, pinned = state.entries.filter(function (e) { return e.lat != null; }).length;
        var saved = state.places.filter(function (p) { return p.s; }).length, visited = n - saved;
        return '<div class="pv-mapbox">' +
            '<div id="pv-map"></div>' +
            '<div class="pv-mapbar">' +
            '<span><i class="pv-dot visited"></i>去过 ' + visited + ' · <i class="pv-dot saved"></i>收藏 ' + saved +
            ' · <i class="pv-dot entry"></i>记录 ' + pinned + '</span>' +
            '<span class="pv-spacer"></span>' +
            '<label class="btn btn-small">导入 Google 地图记录<input type="file" id="pv-import" accept=".json,.csv,application/json,text/csv" multiple hidden></label>' +
            (n ? '<button class="btn btn-small btn-ghost" data-act="clear-places">清除导入的地点</button>' : '') +
            '<button class="btn btn-small btn-ghost" data-act="import-help">如何导出？</button>' +
            '</div></div>';
    }

    function renderLife() {
        var list = state.entries.slice().sort(function (a, b) {
            return (b.year - a.year) || (b.month - a.month) || String(b.id).localeCompare(String(a.id));
        });
        if (!list.length) return '<p class="todo">还没有记录，点击“新增记录”开始写吧。</p>';
        var h = "", year = null;
        list.forEach(function (e) {
            if (e.year !== year) {
                if (year !== null) h += '</div></div>';
                year = e.year;
                h += '<div class="year-group"><div class="year-label">' + esc(year) + '</div><div>';
            }
            h += '<div class="life-entry">' +
                '<div class="entry-actions"><button class="btn btn-small" data-act="edit" data-id="' + esc(e.id) + '">Edit / 编辑</button>' +
                '<button class="btn btn-small btn-danger" data-act="del" data-id="' + esc(e.id) + '">Delete / 删除</button></div>' +
                '<span class="month">' + esc(MONTHS[(e.month || 1) - 1]) + '</span>' +
                '<h4>' + esc(e.title) + '</h4>' +
                (e.place ? '<div class="place">' + (e.lat != null ? '📍 ' : '') + esc(e.place) + '</div>' : '') +
                paras(e.text) + '</div>';
        });
        h += '</div></div>';
        return h;
    }

    // ---------------- render: goals ----------------
    var STATUS = { todo: "未开始 Not started", doing: "进行中 In progress", done: "已完成 Done", paused: "暂停/放弃 Paused" };
    var CATS = ["Career 事业", "Research 科研", "Learning 学习", "Health 健康", "Finance 财务", "Travel 旅行", "Relationships 家人朋友", "Personal 个人", "Other 其他"];
    function renderGoals() {
        var list = state.entries.slice();
        if (!list.length) return '<p class="todo">还没有目标，点击“新增目标”写下第一个吧。</p>';
        var order = { doing: 0, todo: 1, paused: 2, done: 3 };
        list.sort(function (a, b) {
            return (b.year - a.year) || (order[a.status] - order[b.status]) || String(a.due || "9").localeCompare(String(b.due || "9"));
        });
        var h = "", year = null;
        list.forEach(function (g) {
            if (g.year !== year) {
                if (year !== null) h += '</div></div>';
                year = g.year;
                var ys = list.filter(function (x) { return x.year === year; });
                var done = ys.filter(function (x) { return x.status === "done"; }).length;
                h += '<div class="year-group"><div class="year-label">' + esc(year) +
                    '<div class="goal-count">' + done + ' / ' + ys.length + ' 完成</div></div><div>';
            }
            var pct = g.status === "done" ? 100 : Math.max(0, Math.min(100, parseInt(g.progress, 10) || 0));
            h += '<div class="goal goal-' + esc(g.status) + '">' +
                '<div class="entry-actions"><button class="btn btn-small" data-act="edit" data-id="' + esc(g.id) + '">Edit / 编辑</button>' +
                '<button class="btn btn-small btn-danger" data-act="del" data-id="' + esc(g.id) + '">Delete / 删除</button></div>' +
                '<div class="goal-top"><span class="goal-status">' + esc(STATUS[g.status] || "") + '</span>' +
                (g.category ? '<span class="goal-cat">' + esc(g.category) + '</span>' : '') +
                (g.due ? '<span class="goal-due">截止 ' + esc(g.due) + '</span>' : '') + '</div>' +
                '<h4>' + (g.status === "done" ? "✓ " : "") + esc(g.title) + '</h4>' +
                '<div class="goal-bar"><span style="width:' + pct + '%"></span></div><div class="goal-pct">' + pct + '%</div>' +
                (g.why ? '<div class="goal-why">' + paras(g.why) + '</div>' : '') +
                (g.steps ? '<div class="goal-steps">' + paras(g.steps) + '</div>' : '') +
                (g.review ? '<div class="label" style="margin-top:12px">Review · 复盘</div>' + paras(g.review) : '') +
                '</div>';
        });
        return h + '</div></div>';
    }

    function render() {
        if (state.dirty) saveDraft();
        root.innerHTML = toolbar() + '<div class="pv-content">' +
            (KIND === "books" ? renderBooks() : KIND === "goals" ? renderGoals() : mapBlock() + renderLife()) + '</div>';
        if (KIND === "life") initMap();
    }

    // ---------------- editor ----------------
    function field(label, name, val, type, hint) {
        var input = type === "textarea"
            ? '<textarea name="' + name + '" rows="5">' + esc(val) + '</textarea>'
            : '<input type="' + (type || "text") + '" name="' + name + '" value="' + esc(val) + '">';
        return '<label class="pv-field"><span>' + label + (hint ? ' <em>' + hint + '</em>' : '') + '</span>' + input + '</label>';
    }

    function ideaBlock(it) {
        it = it || { title: "", date: today(), text: "" };
        return '<div class="pv-idea">' +
            '<div class="pv-row">' + field("小标题 Title", "i_title", it.title) + field("日期 Date", "i_date", it.date) + '</div>' +
            field("内容 Text", "i_text", it.text, "textarea", "换行即分段") +
            '<button type="button" class="btn btn-small btn-danger" data-act="rm-idea">删除这条要点</button></div>';
    }

    function openEditor(id) {
        var item = id ? state.entries.filter(function (x) { return x.id === id; })[0] : null;
        var h = '<div class="pv-modal"><form class="pv-form" id="pv-form"><h2>' +
            (item ? "编辑 Edit" : "新增 New") + '</h2>';
        if (KIND === "books") {
            var b = item || { title: "", author: "", readDate: "", summary: "", why: "", ideas: [], quote: "", thoughts: "" };
            h += '<div class="pv-row">' + field("书名 Title *", "title", b.title) + field("作者 Author", "author", b.author) + '</div>' +
                field("阅读时间 Read in", "readDate", b.readDate, "text", "例如 November 2025") +
                field("内容简介 Summary", "summary", b.summary, "textarea") +
                field("阅读动机 Why I read it", "why", b.why, "textarea") +
                '<div class="pv-sub">要点 Key ideas</div><div id="pv-ideas">' +
                (b.ideas.length ? b.ideas.map(ideaBlock).join("") : ideaBlock()) + '</div>' +
                '<button type="button" class="btn btn-small" data-act="add-idea">＋ 添加要点</button>' +
                field("摘录 Favourite quote", "quote", b.quote, "textarea") +
                field("我的思考 My thoughts", "thoughts", b.thoughts, "textarea");
        } else if (KIND === "goals") {
            var g = item || { year: new Date().getFullYear(), title: "", category: "", status: "todo", progress: 0, due: "", why: "", steps: "", review: "" };
            var sOpts = Object.keys(STATUS).map(function (k) {
                return '<option value="' + k + '"' + (g.status === k ? " selected" : "") + '>' + STATUS[k] + '</option>'; }).join("");
            var cOpts = '<option value="">—</option>' + CATS.map(function (c) {
                return '<option' + (g.category === c ? " selected" : "") + '>' + c + '</option>'; }).join("");
            h += field("目标 Goal *", "title", g.title, "text", "例如：找到一份地质力学方向的工作") +
                '<div class="pv-row">' + field("年份 Year", "year", g.year, "number") +
                '<label class="pv-field"><span>类别 Category</span><select name="category">' + cOpts + '</select></label>' +
                field("截止日期 Due", "due", g.due, "date") + '</div>' +
                '<div class="pv-row"><label class="pv-field"><span>状态 Status</span><select name="status">' + sOpts + '</select></label>' +
                '<label class="pv-field"><span>进度 Progress <em id="pv-pct">' + (g.progress || 0) + '%</em></span>' +
                '<input type="range" name="progress" min="0" max="100" step="5" value="' + (g.progress || 0) + '"></label></div>' +
                field("为什么 Why", "why", g.why, "textarea", "这个目标对你意味着什么") +
                field("计划/步骤 Steps", "steps", g.steps, "textarea", "每行一步") +
                field("复盘 Review", "review", g.review, "textarea", "完成或年底时写");
        } else {
            var d = new Date();
            var e = item || { year: d.getFullYear(), month: d.getMonth() + 1, title: "", place: "", text: "" };
            var opts = MONTHS.map(function (m, i) {
                return '<option value="' + (i + 1) + '"' + (e.month === i + 1 ? " selected" : "") + '>' + (i + 1) + '月 ' + m + '</option>';
            }).join("");
            h += '<div class="pv-row">' + field("年份 Year", "year", e.year, "number") +
                '<label class="pv-field"><span>月份 Month</span><select name="month">' + opts + '</select></label></div>' +
                field("标题 Title *", "title", e.title) +
                '<div class="pv-row pv-geo">' + field("地点 Place", "place", e.place, "text", "可选，例如 Delft, Netherlands") +
                '<button type="button" class="btn btn-small" data-act="geocode">在地图上定位</button></div>' +
                '<input type="hidden" name="lat" value="' + (e.lat != null ? e.lat : "") + '">' +
                '<input type="hidden" name="lng" value="' + (e.lng != null ? e.lng : "") + '">' +
                '<div class="pv-geo-msg">' + (e.lat != null ? "✓ 已定位 (" + e.lat + ", " + e.lng + ")" : "") + '</div>' +
                field("内容 Text", "text", e.text, "textarea", "换行即分段");
        }
        h += '<div class="pv-actions"><button type="button" class="btn btn-ghost" data-act="cancel">取消 Cancel</button>' +
            '<button type="submit" class="btn btn-primary">保存 Save</button></div>' +
            '<p class="pv-hint">点“保存”会直接保存到网站；如果网络或令牌有问题，内容会先暂存在这台设备上，不会丢失。</p></form></div>';
        var wrap = document.createElement("div");
        wrap.innerHTML = h;
        document.body.appendChild(wrap.firstChild);
        var form = $("#pv-form");
        form.querySelector("input, textarea").focus();
        if (form.elements.progress) form.elements.progress.addEventListener("input", function () {
            $("#pv-pct").textContent = form.elements.progress.value + "%"; });
        if (form.elements.place && form.elements.lat) {
            form.elements.place.addEventListener("input", function () {
                form.elements.lat.value = ""; form.elements.lng.value = "";
                $(".pv-geo-msg", form).textContent = "";
            });
        }

        form.addEventListener("click", function (ev) {
            var act = ev.target.getAttribute("data-act");
            if (act === "add-idea") { var t = document.createElement("div"); t.innerHTML = ideaBlock(); $("#pv-ideas").appendChild(t.firstChild); }
            if (act === "rm-idea") ev.target.closest(".pv-idea").remove();
            if (act === "cancel") closeEditor();
            if (act === "geocode") geocode(form);
        });
        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            var f = form.elements, obj;
            if (!f.title.value.trim()) { f.title.focus(); return; }
            if (KIND === "books") {
                obj = { id: item ? item.id : uid(), title: f.title.value.trim(), author: f.author.value.trim(),
                    readDate: f.readDate.value.trim(), summary: f.summary.value, why: f.why.value,
                    quote: f.quote.value.trim(), thoughts: f.thoughts.value, ideas: [] };
                form.querySelectorAll(".pv-idea").forEach(function (blk) {
                    var t = blk.querySelector('[name="i_title"]').value.trim(),
                        dt = blk.querySelector('[name="i_date"]').value.trim(),
                        tx = blk.querySelector('[name="i_text"]').value;
                    if (t || tx.trim()) obj.ideas.push({ title: t, date: dt, text: tx });
                });
            } else if (KIND === "goals") {
                obj = { id: item ? item.id : uid(), year: parseInt(f.year.value, 10) || new Date().getFullYear(),
                    title: f.title.value.trim(), category: f.category.value, due: f.due.value, status: f.status.value,
                    progress: f.status.value === "done" ? 100 : parseInt(f.progress.value, 10) || 0,
                    why: f.why.value, steps: f.steps.value, review: f.review.value };
            } else {
                obj = { id: item ? item.id : uid(), year: parseInt(f.year.value, 10) || new Date().getFullYear(),
                    month: parseInt(f.month.value, 10), title: f.title.value.trim(), place: f.place.value.trim(), text: f.text.value };
                if (f.lat.value && obj.place) { obj.lat = parseFloat(f.lat.value); obj.lng = parseFloat(f.lng.value); }
            }
            if (item) state.entries = state.entries.map(function (x) { return x.id === item.id ? obj : x; });
            else state.entries.unshift(obj);
            state.dirty = true;
            closeEditor(); render();
            save();
        });
    }
    function geocode(form) {
        var q = form.elements.place.value.trim(), msg = $(".pv-geo-msg", form);
        if (!q) { form.elements.place.focus(); return; }
        msg.textContent = "定位中…";
        fetch("https://nominatim.openstreetmap.org/search?format=json&limit=1&q=" + encodeURIComponent(q))
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (!res.length) { msg.textContent = "没有找到这个地点，换个写法试试（例如加上国家）。"; return; }
                var lat = Math.round(res[0].lat * 1e5) / 1e5, lng = Math.round(res[0].lon * 1e5) / 1e5;
                form.elements.lat.value = lat; form.elements.lng.value = lng;
                msg.textContent = "✓ 已定位：" + res[0].display_name;
            })
            .catch(function () { msg.textContent = "定位失败，请检查网络。"; });
    }

    // ---------------- map (Leaflet + OpenStreetMap) ----------------
    var leafletLoading = null, map = null;
    function loadLeaflet() {
        if (window.L) return Promise.resolve();
        if (leafletLoading) return leafletLoading;
        leafletLoading = new Promise(function (res, rej) {
            var css = document.createElement("link");
            css.rel = "stylesheet"; css.href = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css";
            document.head.appendChild(css);
            var s = document.createElement("script");
            s.src = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js";
            s.onload = res; s.onerror = rej;
            document.head.appendChild(s);
        });
        return leafletLoading;
    }

    function initMap() {
        var el = document.getElementById("pv-map");
        if (!el) return;
        loadLeaflet().then(function () {
            if (map) { map.remove(); map = null; }
            map = L.map(el, { scrollWheelZoom: false, worldCopyJump: true });
            L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
                maxZoom: 18, attribution: "&copy; OpenStreetMap contributors" }).addTo(map);
            var pts = [];
            state.places.forEach(function (p) {
                var tip = (p.n ? "<b>" + esc(p.n) + "</b><br>" : "") + (p.s ? "⭐ " + esc(p.s) + "<br>" : "") + (p.note ? esc(p.note) + "<br>" : "") +
                    (p.f ? esc(p.f) + (p.l && p.l !== p.f ? " – " + esc(p.l) : "") : "") +
                    (p.c > 1 ? "<br>" + p.c + " 次" : "");
                L.circleMarker([p.lat, p.lng], p.s
                        ? { radius: 6, color: "#7b2cbf", weight: 1, fillColor: "#9d4edd", fillOpacity: 0.8 }
                        : { radius: 5, color: "#e8590c", weight: 1, fillColor: "#ff922b", fillOpacity: 0.75 })
                    .bindPopup(tip || "去过的地点").addTo(map);
                pts.push([p.lat, p.lng]);
            });
            state.entries.forEach(function (e) {
                if (e.lat == null) return;
                L.marker([e.lat, e.lng]).bindPopup("<b>" + esc(e.title) + "</b><br>" +
                    esc(MONTHS[(e.month || 1) - 1]) + " " + esc(e.year) + (e.place ? "<br>" + esc(e.place) : "")).addTo(map);
                pts.push([e.lat, e.lng]);
            });
            if (pts.length) map.fitBounds(pts, { padding: [30, 30], maxZoom: 10 });
            else map.setView([35, 60], 2);
        }).catch(function () { el.innerHTML = '<p class="todo" style="padding:20px">地图加载失败，请检查网络。</p>'; });
    }

    // ---------------- import Google Maps data ----------------
    function parseLL(v) {
        if (!v) return null;
        if (typeof v === "object") {
            if (v.latLng) return parseLL(v.latLng);
            var la = v.latitude != null ? v.latitude : (v.latitudeE7 != null ? v.latitudeE7 / 1e7 : v.lat);
            var lo = v.longitude != null ? v.longitude : (v.longitudeE7 != null ? v.longitudeE7 / 1e7 : v.lng);
            return la != null && lo != null ? [parseFloat(la), parseFloat(lo)] : null;
        }
        var parts = String(v).replace("geo:", "").replace(/°/g, "").split(",");
        if (parts.length < 2) return null;
        var a = parseFloat(parts[0]), b = parseFloat(parts[1]);
        return isNaN(a) || isNaN(b) ? null : [a, b];
    }

    function extractVisits(json) {
        var out = [];
        function add(ll, time, name, list) {
            if (!ll || (Math.abs(ll[0]) < 0.001 && Math.abs(ll[1]) < 0.001)) return;
            out.push({ lat: ll[0], lng: ll[1], t: time ? String(time).slice(0, 10) : "", n: name || "", s: list || "" });
        }
        // 1) Phone export: { semanticSegments: [ { startTime, visit: { topCandidate: { placeLocation: { latLng } } } } ] }
        if (json && json.semanticSegments) {
            json.semanticSegments.forEach(function (s) {
                var c = s.visit && s.visit.topCandidate;
                if (c) add(parseLL(c.placeLocation), s.startTime, c.semanticType && c.semanticType !== "UNKNOWN" ? c.semanticType : "");
            });
        }
        // 2) iOS export: [ { startTime, visit: { topCandidate: { placeLocation: "geo:lat,lng" } } } ]
        if (Array.isArray(json)) {
            json.forEach(function (s) {
                var c = s.visit && s.visit.topCandidate;
                if (c) add(parseLL(c.placeLocation), s.startTime, "");
            });
        }
        // 3) Takeout Semantic Location History: { timelineObjects: [ { placeVisit: { location, duration } } ] }
        if (json && json.timelineObjects) {
            json.timelineObjects.forEach(function (o) {
                var v = o.placeVisit;
                if (v && v.location) add(parseLL(v.location), v.duration && (v.duration.startTimestamp || v.duration.startTimestampMs), v.location.name);
            });
        }
        // 4) Saved places / starred places (GeoJSON)
        if (json && json.type === "FeatureCollection" && json.features) {
            json.features.forEach(function (f) {
                var c = f.geometry && f.geometry.coordinates, pr = f.properties || {};
                if (c) add([c[1], c[0]], pr.date || pr.Published || pr.Updated || "",
                    (pr.location && pr.location.name) || pr.Title || pr.name, "Starred / 已加星标");
            });
        }
        return out;
    }

    function mergePlaces(visits) {
        var idx = {}, added = 0;
        state.places.forEach(function (p, i) { idx[p.lat.toFixed(3) + "," + p.lng.toFixed(3)] = i; });
        visits.forEach(function (v) {
            var k = v.lat.toFixed(3) + "," + v.lng.toFixed(3);
            if (idx[k] != null) {
                var p = state.places[idx[k]];
                p.c = (p.c || 1) + 1;
                if (v.t && (!p.f || v.t < p.f)) p.f = v.t;
                if (v.t && (!p.l || v.t > p.l)) p.l = v.t;
                if (v.n && !p.n) p.n = v.n;
                if (v.s && !p.s) p.s = v.s;
                if (v.note && !p.note) p.note = v.note;
            } else {
                idx[k] = state.places.length;
                state.places.push({ lat: Math.round(v.lat * 1e4) / 1e4, lng: Math.round(v.lng * 1e4) / 1e4,
                    n: v.n || "", f: v.t, l: v.t, c: 1 });
                if (v.s) state.places[state.places.length - 1].s = v.s;
                if (v.note) state.places[state.places.length - 1].note = v.note;
                added++;
            }
        });
        return added;
    }

    // ---- Google Takeout "Saved" lists: one CSV per list (Title, Note, URL, Comment) ----
    function parseCSV(text) {
        var rows = [], row = [], cur = "", q = false;
        text = text.replace(/^\uFEFF/, "");
        for (var i = 0; i < text.length; i++) {
            var ch = text[i];
            if (q) {
                if (ch === '"' && text[i + 1] === '"') { cur += '"'; i++; }
                else if (ch === '"') q = false;
                else cur += ch;
            } else if (ch === '"') q = true;
            else if (ch === ",") { row.push(cur); cur = ""; }
            else if (ch === "\n" || ch === "\r") {
                if (ch === "\r" && text[i + 1] === "\n") i++;
                row.push(cur); cur = ""; if (row.some(function (c) { return c.trim(); })) rows.push(row); row = [];
            } else cur += ch;
        }
        row.push(cur); if (row.some(function (c) { return c.trim(); })) rows.push(row);
        return rows;
    }
    function coordsFromUrl(u) {
        var m = /!3d(-?\d+\.\d+)!4d(-?\d+\.\d+)/.exec(u) || /@(-?\d+\.\d+),(-?\d+\.\d+)/.exec(u) ||
                /[?&](?:q|query|ll)=(-?\d+\.\d+),\+?(-?\d+\.\d+)/.exec(u) || /\/(?:search|place)\/(-?\d+\.\d+),\+?(-?\d+\.\d+)/.exec(u);
        return m ? [parseFloat(m[1]), parseFloat(m[2])] : null;
    }
    function savedListFromCSV(text, fileName) {
        var rows = parseCSV(text);
        if (!rows.length) return [];
        var head = rows[0].map(function (h) { return h.trim().toLowerCase(); });
        var iT = head.indexOf("title"), iN = head.indexOf("note"), iU = head.indexOf("url");
        if (iT < 0 || iU < 0) return [];
        var list = fileName.replace(/\.csv$/i, "");
        return rows.slice(1).map(function (r) {
            return { title: (r[iT] || "").trim(), note: iN >= 0 ? (r[iN] || "").trim() : "", url: r[iU] || "", list: list };
        }).filter(function (x) { return x.title || x.url; });
    }
    function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
    function geocodeName(q) {
        return fetch("https://nominatim.openstreetmap.org/search?format=json&limit=1&q=" + encodeURIComponent(q))
            .then(function (r) { return r.json(); })
            .then(function (res) { return res.length ? [parseFloat(res[0].lat), parseFloat(res[0].lon)] : null; })
            .catch(function () { return null; });
    }
    function resolveSaved(items, onProgress) {
        var out = [], miss = [], i = 0;
        function next() {
            if (i >= items.length) return Promise.resolve({ visits: out, miss: miss });
            var it = items[i++], ll = coordsFromUrl(it.url);
            var p = ll ? Promise.resolve(ll) : (it.title ? sleep(1100).then(function () { return geocodeName(it.title); }) : Promise.resolve(null));
            return p.then(function (res) {
                if (res) out.push({ lat: res[0], lng: res[1], t: "", n: it.title, s: it.list, note: it.note });
                else miss.push(it.title || it.url);
                onProgress(i, items.length);
                return next();
            });
        }
        return next();
    }

    function importFiles(files) {
        var total = 0, added = 0, bad = 0, savedItems = [];
        var jobs = Array.prototype.map.call(files, function (file) {
            return file.text().then(function (txt) {
                if (/\.csv$/i.test(file.name)) {
                    var s = savedListFromCSV(txt, file.name);
                    if (!s.length) bad++;
                    savedItems = savedItems.concat(s);
                    return;
                }
                var v = extractVisits(JSON.parse(txt));
                if (!v.length) bad++;
                total += v.length; added += mergePlaces(v);
            }).catch(function () { bad++; });
        });
        toast("正在读取文件…");
        Promise.all(jobs).then(function () {
            if (!savedItems.length) return [];
            var bar = $(".pv-mapbar span");
            return resolveSaved(savedItems, function (i, n) {
                if (bar) bar.textContent = "正在为收藏地点查找坐标… " + i + " / " + n;
            }).then(function (r) {
                total += r.visits.length; added += mergePlaces(r.visits);
                return r.miss;
            });
        }).then(function (miss) {
            if (added) state.dirty = true;
            render();
            if (total) toast("✓ 读取到 " + total + " 个地点，新增 " + added + " 个。" +
                (miss.length ? miss.length + " 个没找到坐标。" : "") + "记得点“保存到网站”。");
            else toast("没有在文件里找到地点数据。请确认是 Google 地图导出的文件。", true);
            if (miss.length && window.console) console.log("未找到坐标的地点：", miss);
        });
    }

    function importHelp() {
        var wrap = document.createElement("div");
        wrap.innerHTML = '<div class="pv-modal"><div class="pv-form"><h2>如何导出 Google 地图记录</h2>' +
            '<p><b>方式一：时间轴 Timeline（推荐）</b><br>手机上打开 <b>Google 地图</b> → 点右上角头像 → <b>你的时间轴 (Your Timeline)</b> → 右上角 <b>⋮</b> → <b>位置和隐私设置</b> → <b>导出时间轴数据 (Export Timeline data)</b>。<br>' +
            '安卓也可以在 <b>手机设置 → 位置信息 → 位置信息服务 → 时间轴 → 导出时间轴数据</b>。<br>会得到一个 <code>Timeline.json</code> 文件，传到电脑或直接在手机上用本页“导入”按钮选择它。</p>' +
            '<p><b>方式二：你收藏/标注的地点（Google Takeout）</b><br>电脑上打开 <b>takeout.google.com</b> → 先点“取消全选” → 勾选 <b>已保存 (Saved)</b> 和 <b>地图（您的地点）Maps (your places)</b> → 下一步 → 创建导出。几分钟后邮件里会有下载链接。解压后：<br>' +
            '• <code>Maps (your places)/Saved Places.json</code>：加星标的地点<br>' +
            '• <code>Saved/</code> 文件夹里的每个 <code>.csv</code>：你的每个收藏列表（想去的地方、收藏夹、自建列表等）<br>' +
            '在本页点“导入”，可以一次多选这些文件。CSV 里没有坐标的地点会按名称自动查找，每个约 1 秒，请耐心等待。</p>' +
            '<p><b>方式三：Takeout 里的旧时间轴</b><br>勾选 <b>Location History (Timeline)</b>，可导出 2024 年迁移前的历史记录。</p>' +
            '<p class="pv-hint">文件只在你的浏览器里读取，只提取“去过的地点”的坐标和日期，并和其他内容一起加密保存，不会以明文上传。</p>' +
            '<div class="pv-actions"><button type="button" class="btn btn-primary" data-act="cancel">知道了</button></div></div></div>';
        document.body.appendChild(wrap.firstChild);
        $(".pv-modal [data-act=cancel]").addEventListener("click", closeEditor);
    }

    function closeEditor() { var m = $(".pv-modal"); if (m) m.remove(); }

    // ---------------- settings (token) ----------------
    function getToken() { try { return localStorage.getItem(LS_TOKEN) || ""; } catch (e) { return ""; } }

    function openSettings(afterSave) {
        var has = !!getToken();
        var wrap = document.createElement("div");
        wrap.innerHTML = '<div class="pv-modal"><form class="pv-form" id="pv-set"><h2>GitHub 发布设置</h2>' +
            '<p>保存到网站需要一个 GitHub 访问令牌（token）。它只保存在<strong>这台设备的浏览器</strong>里，不会上传到网站。你的内容已暂存在本机，设置好令牌后会自动发布。</p>' +
            '<p class="pv-hint" style="margin-top:0">还没有令牌？<a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noopener">点这里生成</a>：Repository access 只选 ShihaoTUD.github.io，Permissions → Contents 选 Read and write。</p>' +
            (has ? '<p class="pv-ok">✓ 已设置令牌。如需更换，在下面粘贴新的令牌。</p>' : '') +
            '<label class="pv-field"><span>GitHub token <em>以 github_pat_ 开头</em></span>' +
            '<input type="text" name="token" placeholder="github_pat_…" autocomplete="off" autocapitalize="off" spellcheck="false" ' +
            'data-lpignore="true" data-1p-ignore style="font-family:monospace;-webkit-text-security:disc"></label>' +
            '<div class="pv-actions">' +
            (has ? '<button type="button" class="btn btn-danger" data-act="clear">清除令牌</button>' : '') +
            '<button type="button" class="btn btn-ghost" data-act="cancel">取消</button>' +
            '<button type="submit" class="btn btn-primary">' + (afterSave ? "保存令牌并发布" : "保存令牌") + '</button></div></form></div>';
        document.body.appendChild(wrap.firstChild);
        var form = $("#pv-set");
        form.elements.token.focus();
        form.addEventListener("click", function (ev) {
            var act = ev.target.getAttribute("data-act");
            if (act === "cancel") closeEditor();
            if (act === "clear") { try { localStorage.removeItem(LS_TOKEN); } catch (e) {} closeEditor(); toast("令牌已清除"); }
        });
        form.addEventListener("submit", function (ev) {
            ev.preventDefault();
            var t = form.elements.token.value.trim();
            if (!t) { form.elements.token.focus(); return; }
            if (!/^(github_pat_|ghp_)/.test(t)) {
                toast("这不是 GitHub 令牌。请粘贴在 GitHub 生成的、以 github_pat_ 开头的那串字符，不是网站密码。", true);
                form.elements.token.select(); return;
            }
            try { localStorage.setItem(LS_TOKEN, t); } catch (e) {}
            closeEditor();
            if (afterSave) save();
        });
    }

    // ---------------- save to GitHub ----------------
    function gh(path, opts) {
        opts = opts || {};
        opts.headers = { "Authorization": "Bearer " + getToken(), "Accept": "application/vnd.github+json" };
        return fetch("https://api.github.com/repos/" + REPO + "/contents/" + path + (opts.method ? "" : "?ref=" + BRANCH + "&t=" + Date.now()), opts);
    }

    function save() {
        if (!getToken()) { openSettings(true); return; }
        var btn = $('[data-act="save"]');
        if (btn) { btn.disabled = true; btn.textContent = "Saving… / 保存中…"; }
        encryptData({ entries: state.entries, places: state.places, updated: Date.now() }).then(function (text) {
            return gh(DATA_PATH).then(function (r) {
                if (r.status === 401 || r.status === 403) throw new Error("auth");
                return r.ok ? r.json() : {};
            }).then(function (cur) {
                return gh(DATA_PATH, { method: "PUT", body: JSON.stringify({
                    message: "Update " + KIND + " (private, encrypted)",
                    content: btoa(text), branch: BRANCH, sha: cur.sha }) });
            }).then(function (r) {
                if (r.status === 401 || r.status === 403) throw new Error("auth");
                if (!r.ok) throw new Error("http " + r.status);
                fileCache = JSON.parse(text);
                state.dirty = false; clearDraft(); render();
                toast("✓ 已保存到网站。");
            });
        }).catch(function (e) {
            render();
            if (e.message === "auth") { toast("令牌无效、已过期或没有写入权限，请重新设置。内容已暂存在本机。", true); openSettings(true); }
            else toast("保存失败（" + e.message + "）。内容已暂存在本机，稍后点“保存到网站”重试。", true);
        });
    }

    function toast(msg, bad) {
        var t = document.createElement("div");
        t.className = "pv-toast" + (bad ? " bad" : "");
        t.textContent = msg;
        document.body.appendChild(t);
        setTimeout(function () { t.remove(); }, 4500);
    }

    // ---------------- events ----------------
    root.addEventListener("click", function (ev) {
        var el = ev.target.closest("[data-act]");
        if (!el) return;
        var act = el.getAttribute("data-act"), id = el.getAttribute("data-id");
        if (act === "new") openEditor(null);
        if (act === "edit") openEditor(id);
        if (act === "del") {
            var it = state.entries.filter(function (x) { return x.id === id; })[0];
            if (it && window.confirm("确定删除“" + it.title + "”吗？（点“保存到网站”后才会生效）")) {
                state.entries = state.entries.filter(function (x) { return x.id !== id; });
                state.dirty = true; render();
            }
        }
        if (act === "save") save();
        if (act === "import-help") importHelp();
        if (act === "clear-places" && window.confirm("确定清除所有从 Google 地图导入的地点吗？（你自己写的记录不受影响）")) {
            state.places = []; state.dirty = true; render();
        }
        if (act === "settings") openSettings(false);
        if (act === "lock") {
            if (state.dirty && !window.confirm("有未保存的修改，确定要锁定吗？")) return;
            try { localStorage.removeItem(LS_KEY); } catch (e) {}
            state = { key: null, salt: null, entries: [], places: [], dirty: false };
            showLock();
        }
    });

    root.addEventListener("change", function (ev) {
        if (ev.target.id === "pv-import" && ev.target.files.length) importFiles(ev.target.files);
    });

    window.addEventListener("beforeunload", function (e) {
        if (state.dirty) { e.preventDefault(); e.returnValue = ""; }
    });

    // ---------------- start ----------------
    if (!window.crypto || !crypto.subtle) {
        root.innerHTML = '<p class="todo">This browser does not support encryption. Please use a modern browser over HTTPS.</p>';
        return;
    }
    function afterUnlock() {
        return restoreDraft(state.remoteUpdated).then(function (restored) {
            render();
            if (restored) toast("已恢复上次没有保存到网站的内容，请点“保存到网站”。");
        });
    }
    tryRemembered().then(afterUnlock).catch(function () { showLock(); });
})();
