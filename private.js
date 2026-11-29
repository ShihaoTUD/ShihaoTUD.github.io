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
        return fetch(DATA_PATH + "?t=" + Date.now(), { cache: "no-store" })
            .then(function (r) { if (!r.ok) throw new Error("data file missing"); return r.json(); })
            .then(function (f) { fileCache = f; return f; });
    }

    function unlockWithPassword(pw, remember) {
        return loadFile().then(function (file) {
            var salt = unb64(file.salt);
            return deriveKey(pw, salt).then(function (key) {
                return decryptFile(file, key).then(function (data) {
                    state.key = key; state.salt = salt; state.entries = data.entries || []; state.places = data.places || [];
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
                        state.key = key; state.salt = unb64(file.salt); state.entries = data.entries || []; state.places = data.places || [];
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
                .then(render)
                .catch(function () { showLock("Wrong password / 密码错误"); });
        });
    }

    // ---------------- toolbar ----------------
    function toolbar() {
        return '<div class="pv-toolbar">' +
            '<button class="btn btn-primary" data-act="new">＋ ' + (KIND === "books" ? "New book / 新增书籍" : "New entry / 新增记录") + '</button>' +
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
        return '<div class="pv-mapbox">' +
            '<div id="pv-map"></div>' +
            '<div class="pv-mapbar">' +
            '<span>📍 ' + n + ' 个去过的地点（来自 Google 地图）· ' + pinned + ' 条记录带定位</span>' +
            '<span class="pv-spacer"></span>' +
            '<label class="btn btn-small">导入 Google 地图记录<input type="file" id="pv-import" accept=".json,application/json" multiple hidden></label>' +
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

    function render() {
        root.innerHTML = toolbar() + '<div class="pv-content">' +
            (KIND === "books" ? renderBooks() : mapBlock() + renderLife()) + '</div>';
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
            '<button type="submit" class="btn btn-primary">完成 Done</button></div>' +
            '<p class="pv-hint">点“完成”后内容先保存在本页，再点顶部的“保存到网站”才会发布。</p></form></div>';
        var wrap = document.createElement("div");
        wrap.innerHTML = h;
        document.body.appendChild(wrap.firstChild);
        var form = $("#pv-form");
        form.querySelector("input, textarea").focus();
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
            } else {
                obj = { id: item ? item.id : uid(), year: parseInt(f.year.value, 10) || new Date().getFullYear(),
                    month: parseInt(f.month.value, 10), title: f.title.value.trim(), place: f.place.value.trim(), text: f.text.value };
                if (f.lat.value && obj.place) { obj.lat = parseFloat(f.lat.value); obj.lng = parseFloat(f.lng.value); }
            }
            if (item) state.entries = state.entries.map(function (x) { return x.id === item.id ? obj : x; });
            else state.entries.unshift(obj);
            state.dirty = true;
            closeEditor(); render();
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
                var tip = (p.n ? "<b>" + esc(p.n) + "</b><br>" : "") +
                    (p.f ? esc(p.f) + (p.l && p.l !== p.f ? " – " + esc(p.l) : "") : "") +
                    (p.c > 1 ? "<br>" + p.c + " 次" : "");
                L.circleMarker([p.lat, p.lng], { radius: 5, color: "#e8590c", weight: 1, fillColor: "#ff922b", fillOpacity: 0.75 })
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
        function add(ll, time, name) {
            if (!ll || (Math.abs(ll[0]) < 0.001 && Math.abs(ll[1]) < 0.001)) return;
            out.push({ lat: ll[0], lng: ll[1], t: time ? String(time).slice(0, 10) : "", n: name || "" });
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
                if (c) add([c[1], c[0]], pr.date || pr.Updated || "", (pr.location && pr.location.name) || pr.Title || pr.name);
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
            } else {
                idx[k] = state.places.length;
                state.places.push({ lat: Math.round(v.lat * 1e4) / 1e4, lng: Math.round(v.lng * 1e4) / 1e4,
                    n: v.n || "", f: v.t, l: v.t, c: 1 });
                added++;
            }
        });
        return added;
    }

    function importFiles(files) {
        var total = 0, added = 0, bad = 0;
        var jobs = Array.prototype.map.call(files, function (file) {
            return file.text().then(function (txt) {
                var v = extractVisits(JSON.parse(txt));
                if (!v.length) bad++;
                total += v.length; added += mergePlaces(v);
            }).catch(function () { bad++; });
        });
        toast("正在读取文件…");
        Promise.all(jobs).then(function () {
            if (added) state.dirty = true;
            render();
            if (total) toast("✓ 读取到 " + total + " 次到访，新增 " + added + " 个地点。记得点“保存到网站”。");
            else toast("没有在文件里找到地点数据。请确认是 Google 地图导出的 Timeline 文件。", true);
        });
    }

    function importHelp() {
        var wrap = document.createElement("div");
        wrap.innerHTML = '<div class="pv-modal"><div class="pv-form"><h2>如何导出 Google 地图记录</h2>' +
            '<p><b>方式一：时间轴 Timeline（推荐）</b><br>手机上打开 <b>Google 地图</b> → 点右上角头像 → <b>你的时间轴 (Your Timeline)</b> → 右上角 <b>⋮</b> → <b>位置和隐私设置</b> → <b>导出时间轴数据 (Export Timeline data)</b>。<br>' +
            '安卓也可以在 <b>手机设置 → 位置信息 → 位置信息服务 → 时间轴 → 导出时间轴数据</b>。<br>会得到一个 <code>Timeline.json</code> 文件，传到电脑或直接在手机上用本页“导入”按钮选择它。</p>' +
            '<p><b>方式二：Google Takeout</b><br>打开 takeout.google.com，只勾选 <b>Location History (Timeline)</b> 或 <b>Saved / 地图（你的地点）</b>，导出后解压，选择里面的 .json 文件（可一次选多个）。</p>' +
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
            '<p>保存到网站需要一个 GitHub 访问令牌（token）。它只保存在<strong>这台设备的浏览器</strong>里，不会上传到网站。</p>' +
            (has ? '<p class="pv-ok">✓ 已设置令牌。如需更换，在下面粘贴新的令牌。</p>' : '') +
            field("GitHub token", "token", "", "password") +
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
        encryptData({ entries: state.entries, places: state.places }).then(function (text) {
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
                state.dirty = false; render();
                toast("✓ 已保存。网站约 1 分钟后更新。");
            });
        }).catch(function (e) {
            render();
            if (e.message === "auth") { toast("令牌无效或没有权限，请重新设置。", true); openSettings(true); }
            else toast("保存失败，请检查网络后重试。(" + e.message + ")", true);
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
    tryRemembered().then(render).catch(function () { showLock(); });
})();
