/* SRD Service Request Desk: small progressive enhancements. Every page works without this file. */
(function () {
    document.documentElement.classList.add("js");

    /* Show / hide passcode */
    document.querySelectorAll("[data-pass-toggle]").forEach(function (button) {
        var input = document.getElementById(button.getAttribute("aria-controls"));
        if (!input) return;
        button.addEventListener("click", function () {
            var shown = input.type === "text";
            input.type = shown ? "password" : "text";
            button.setAttribute("aria-pressed", String(!shown));
            button.setAttribute("aria-label", shown ? "Show passcode" : "Hide passcode");
        });
    });

    /* New request: picking a job type pre-picks the unit that handles it (the same
       routing the server applies), unless the requester already chose one themselves. */
    var routesEl = document.getElementById("job-type-routes");
    var unitSelect = document.querySelector('select[name="unit"]');
    if (routesEl && unitSelect) {
        var routes = {};
        try { routes = JSON.parse(routesEl.textContent) || {}; } catch (e) {}
        var unitHint = document.querySelector("[data-unit-hint]");
        var userPickedUnit = unitSelect.value !== "";
        unitSelect.addEventListener("change", function () { userPickedUnit = true; });
        document.querySelectorAll('input[name="job_type"]').forEach(function (radio) {
            radio.addEventListener("change", function () {
                var unitId = routes[radio.value];
                if (!unitId || userPickedUnit) return;
                unitSelect.value = String(unitId);
                if (unitHint && unitSelect.selectedIndex > 0) {
                    unitHint.textContent = radio.value + " requests go to " +
                        unitSelect.options[unitSelect.selectedIndex].text + ". You can still change it.";
                }
            });
        });
    }

    /* Show the "What kind of work?" field only while Others is the picked category */
    document.querySelectorAll("[data-show-for-category]").forEach(function (field) {
        var wanted = field.getAttribute("data-show-for-category");
        var input = field.querySelector("input, textarea");
        var radios = document.querySelectorAll('input[name="work_category"]');
        var sync = function () {
            var picked = document.querySelector('input[name="work_category"]:checked');
            var keep = (picked && picked.value === wanted) ||
                (input && input.value.trim() !== "") || field.hasAttribute("data-invalid");
            field.hidden = !keep;
        };
        radios.forEach(function (r) { r.addEventListener("change", sync); });
        sync();
    });

    /* Collapse the sidebar to an icon rail; the choice is remembered per browser */
    var railToggle = document.querySelector(".rail-toggle");
    if (railToggle) {
        var root = document.documentElement;
        var syncRail = function () {
            var collapsed = root.classList.contains("rail-collapsed");
            railToggle.setAttribute("aria-expanded", String(!collapsed));
            railToggle.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
        };
        railToggle.hidden = false;
        syncRail();
        railToggle.addEventListener("click", function () {
            var collapsed = root.classList.toggle("rail-collapsed");
            try { localStorage.setItem("fms-rail", collapsed ? "collapsed" : "open"); } catch (e) {}
            syncRail();
        });
    }

    /* Sliding pill behind the selected item of a group. Each edge of the pill is
       its own inset (left, right, top, bottom), so the edge heading toward the new
       item can lead quickly while the far edge trails; CSS owns the timing. */
    function slidingPill(group) {
        var pill = document.createElement("span");
        pill.className = "pill";
        pill.setAttribute("aria-hidden", "true");
        group.insertBefore(pill, group.firstChild);
        group.classList.add("has-pill");
        var current = group.querySelector("[aria-selected='true']");

        /* Fractional insets from the padding box, in scrolled-content coordinates */
        function edges(target) {
            var g = group.getBoundingClientRect();
            var r = target.getBoundingClientRect();
            var l = r.left - g.left - group.clientLeft + group.scrollLeft;
            var t = r.top - g.top - group.clientTop + group.scrollTop;
            return { l: l, t: t, r: group.clientWidth - (l + r.width), b: group.clientHeight - (t + r.height) };
        }
        function paint(e) {
            pill.style.left = e.l + "px";
            pill.style.right = e.r + "px";
            pill.style.top = e.t + "px";
            pill.style.bottom = e.b + "px";
        }
        function place() {
            if (!current) return;
            pill.classList.remove("is-gliding");
            paint(edges(current));
        }
        place();
        if (document.fonts && document.fonts.ready) document.fonts.ready.then(place);
        if (window.ResizeObserver) new ResizeObserver(place).observe(group);

        return {
            moveTo: function (target) {
                if (!target || target === current) return;
                var from = edges(current || target);
                var to = edges(target);
                var toStart = to.l < from.l || (to.l === from.l && to.t < from.t);
                pill.classList.toggle("to-start", toStart);
                pill.classList.add("is-gliding");
                current = target;
                paint(to);
                if (target.scrollIntoView && group.scrollWidth > group.clientWidth) {
                    target.scrollIntoView({ block: "nearest", inline: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
                }
            }
        };
    }

    /* Status filter tabs over a table's rows (filters the rows on this page) */
    document.querySelectorAll("[data-status-filter]").forEach(function (group) {
        var table = document.getElementById(group.getAttribute("data-status-filter"));
        var empty = document.getElementById(group.getAttribute("data-empty"));
        if (!table) return;
        group.hidden = false;
        var tabs = group.querySelectorAll("[role='tab']");
        var pill = slidingPill(group);
        tabs.forEach(function (tab) {
            tab.addEventListener("click", function () {
                var wanted = tab.getAttribute("data-value");
                var shown = 0;
                tabs.forEach(function (t) { t.setAttribute("aria-selected", String(t === tab)); });
                pill.moveTo(tab);
                table.querySelectorAll("tbody tr").forEach(function (row) {
                    var match = !wanted || row.getAttribute("data-status") === wanted;
                    row.hidden = !match;
                    if (match) shown += 1;
                });
                if (empty) empty.hidden = shown !== 0;
            });
        });
    });

    /* Character counter for limited text areas */
    document.querySelectorAll("[data-count-for]").forEach(function (counter) {
        var field = document.getElementById(counter.getAttribute("data-count-for"));
        var max = Number(counter.getAttribute("data-max")) || 0;
        if (!field) return;
        var render = function () {
            counter.textContent = field.value.length.toLocaleString() + " / " + max.toLocaleString();
        };
        field.addEventListener("input", render);
        render();
    });

    /* Close the account menu on Escape or an outside click */
    document.addEventListener("click", function (event) {
        document.querySelectorAll("details.user-menu[open]").forEach(function (menu) {
            if (!menu.contains(event.target)) menu.removeAttribute("open");
        });
    });
    document.addEventListener("keydown", function (event) {
        if (event.key !== "Escape") return;
        document.querySelectorAll("details.user-menu[open]").forEach(function (menu) {
            menu.removeAttribute("open");
            menu.querySelector("summary").focus();
        });
    });
})();
