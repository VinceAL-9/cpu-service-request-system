/* FMS Service Desk: small progressive enhancements. Every page works without this file. */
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

    /* Status filter tabs over a table's rows (filters the rows on this page) */
    document.querySelectorAll("[data-status-filter]").forEach(function (group) {
        var table = document.getElementById(group.getAttribute("data-status-filter"));
        var empty = document.getElementById(group.getAttribute("data-empty"));
        if (!table) return;
        group.hidden = false;
        var tabs = group.querySelectorAll("[role='tab']");
        tabs.forEach(function (tab) {
            tab.addEventListener("click", function () {
                var wanted = tab.getAttribute("data-value");
                var shown = 0;
                tabs.forEach(function (t) { t.setAttribute("aria-selected", String(t === tab)); });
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
