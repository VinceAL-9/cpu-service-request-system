(() => {
    const display = document.querySelector("[data-task-display]");
    if (!display) return;

    const taskRows = document.getElementById("task-rows");
    const tableWrap = document.getElementById("task-table-wrap");
    const emptyState = document.getElementById("empty-state");
    const weekendState = document.getElementById("weekend-state");
    const noMatchState = document.getElementById("no-match-state");
    const filterForm = document.getElementById("task-filters");
    const statusFilter = document.getElementById("task-status-filter");
    const crewSearch = document.getElementById("task-crew-search");
    const taskCount = document.getElementById("task-count");
    const connectionState = document.getElementById("connection-state");
    const lastUpdated = document.getElementById("last-updated");
    const initialDataElement = document.getElementById("initial-task-data");
    const storageKey = `fms-task-display:${display.dataset.unitId}`;
    const refreshDelayMs = 5000;
    let syncInProgress = false;
    let displayRevoked = false;
    let currentState = null;

    function isTask(task) {
        return task !== null
            && typeof task === "object"
            && Number.isInteger(task.task_id)
            && typeof task.description === "string"
            && typeof task.request_number === "string"
            && Number.isInteger(task.priority_level)
            && task.priority_level >= 1
            && task.priority_level <= 4
            && typeof task.planned_start === "string"
            && typeof task.planned_end === "string"
            && typeof task.urgency === "string"
            && typeof task.status === "string"
            && Array.isArray(task.crew_names)
            && task.crew_names.every((name) => typeof name === "string");
    }

    function isDisplayState(state) {
        return state !== null
            && typeof state === "object"
            && Array.isArray(state.tasks)
            && state.tasks.every(isTask)
            && (state.working_day === undefined || typeof state.working_day === "boolean")
            && typeof state.updated_at === "string"
            && Number.isFinite(Date.parse(state.updated_at));
    }

    function formatTimestamp(value) {
        const date = new Date(value);
        return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
    }

    function addCell(row, value) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
        return cell;
    }

    function pluralTasks(count) {
        return `${count} task${count === 1 ? "" : "s"}`;
    }

    // FR-040 / NFR-002: status and crew name filters combine with AND on the client using a single DocumentFragment paint.
    function matchesFilters(task, status, query) {
        if (status && task.status !== status) return false;
        if (!query) return true;
        return task.crew_names.some((name) => name.toLocaleLowerCase().includes(query));
    }

    function renderState(state) {
        currentState = state;
        const status = statusFilter.value;
        const query = crewSearch.value.trim().toLocaleLowerCase();
        const visibleTasks = state.tasks.filter((task) => matchesFilters(task, status, query));
        const fragment = document.createDocumentFragment();
        for (const task of visibleTasks) {
            const row = document.createElement("tr");
            const priorityCell = document.createElement("td");
            const priority = document.createElement("span");
            priority.className = `priority-badge priority-${task.priority_level}`;
            priority.textContent = `Priority ${task.priority_level}`;
            priorityCell.append(priority);
            row.append(priorityCell);
            addCell(row, task.description);
            addCell(row, task.request_number);
            addCell(row, task.crew_names.join(", "));
            addCell(row, task.planned_start);
            addCell(row, task.planned_end);
            addCell(row, task.urgency);
            addCell(row, task.status);
            fragment.append(row);
        }
        taskRows.replaceChildren(fragment);

        const hasTasks = state.tasks.length > 0;
        const hasMatches = visibleTasks.length > 0;
        const isWeekend = state.working_day === false;
        tableWrap.hidden = !hasMatches;
        noMatchState.hidden = !hasTasks || hasMatches;
        emptyState.hidden = hasTasks || isWeekend;
        weekendState.hidden = hasTasks || !isWeekend;
        taskCount.textContent = visibleTasks.length === state.tasks.length
            ? pluralTasks(state.tasks.length)
            : `${visibleTasks.length} of ${pluralTasks(state.tasks.length)}`;
        lastUpdated.textContent = `Last updated: ${formatTimestamp(state.updated_at)}`;
    }

    function readCachedState() {
        try {
            const rawState = window.localStorage.getItem(storageKey);
            if (!rawState) return null;
            const state = JSON.parse(rawState);
            return isDisplayState(state) ? state : null;
        } catch (error) {
            console.warn("Unable to read the saved task display state.", error);
            return null;
        }
    }

    function saveState(state) {
        try {
            window.localStorage.setItem(storageKey, JSON.stringify(state));
        } catch (error) {
            console.warn("Unable to save the task display state for offline use.", error);
        }
    }

    function setConnectionMessage(message, isOffline) {
        connectionState.textContent = message;
        connectionState.classList.toggle("offline", isOffline);
        connectionState.classList.toggle("online", !isOffline);
    }

    function scheduleSync() {
        window.setTimeout(syncTasks, refreshDelayMs);
    }

    async function syncTasks() {
        if (syncInProgress || displayRevoked) return;
        if (!navigator.onLine) {
            setConnectionMessage("Offline — showing the last loaded tasks.", true);
            scheduleSync();
            return;
        }

        syncInProgress = true;
        try {
            const response = await fetch(display.dataset.dataUrl, {
                method: "GET",
                cache: "no-store",
                credentials: "omit",
                headers: { Accept: "application/json" },
            });
            if (response.status === 404) {
                try {
                    window.localStorage.removeItem(storageKey);
                } catch (error) {
                    console.warn("Unable to clear the revoked task display cache.", error);
                }
                taskRows.replaceChildren();
                tableWrap.hidden = true;
                weekendState.hidden = true;
                noMatchState.hidden = true;
                filterForm.hidden = true;
                emptyState.hidden = false;
                emptyState.textContent = "This display link is no longer valid. Ask unit staff for a new link.";
                taskCount.textContent = "0 tasks";
                setConnectionMessage("Display link revoked.", true);
                displayRevoked = true;
                return;
            }
            if (!response.ok) {
                throw new Error(`Task refresh failed with HTTP ${response.status}.`);
            }

            const state = await response.json();
            if (!isDisplayState(state)) {
                throw new Error("Task refresh returned an invalid display state.");
            }

            renderState(state);
            saveState(state);
            setConnectionMessage("Connected · tasks are syncing automatically.", false);
        } catch (error) {
            console.warn("Task display refresh failed; retaining the last loaded state.", error);
            setConnectionMessage(
                navigator.onLine
                    ? "Unable to reach the task service — showing the last loaded tasks."
                    : "Offline — showing the last loaded tasks.",
                true,
            );
        } finally {
            syncInProgress = false;
            if (!displayRevoked) scheduleSync();
        }
    }

    const initialState = {
        tasks: JSON.parse(initialDataElement.textContent),
        working_day: document.body.dataset.workingDay !== "false",
        updated_at: document.body.dataset.updatedAt,
    };
    const cachedState = readCachedState();
    const initialTime = Date.parse(initialState.updated_at);
    const cachedTime = cachedState ? Date.parse(cachedState.updated_at) : Number.NaN;
    const displayState = cachedState && cachedTime > initialTime ? cachedState : initialState;
    filterForm.hidden = false;
    filterForm.addEventListener("submit", (event) => event.preventDefault());
    statusFilter.addEventListener("change", () => renderState(currentState));
    crewSearch.addEventListener("input", () => renderState(currentState));
    renderState(displayState);
    saveState(displayState);

    window.addEventListener("offline", () => {
        setConnectionMessage("Offline — showing the last loaded tasks.", true);
    });
    window.addEventListener("online", () => {
        setConnectionMessage("Connection restored — refreshing tasks.", false);
        syncTasks();
    });

    syncTasks();
})();
