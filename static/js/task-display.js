(() => {
    const PRIORITY_BADGE_CLASSES = {
        Red: "inline-flex items-center gap-1.5 rounded-full border border-red-400/40 bg-red-500/20 px-2.5 py-1 text-xs font-bold text-red-200 whitespace-nowrap",
        Orange: "inline-flex items-center gap-1.5 rounded-full border border-orange-400/40 bg-orange-500/20 px-2.5 py-1 text-xs font-bold text-orange-200 whitespace-nowrap",
        Yellow: "inline-flex items-center gap-1.5 rounded-full border border-amber-400/40 bg-amber-500/20 px-2.5 py-1 text-xs font-bold text-amber-200 whitespace-nowrap",
        Blue: "inline-flex items-center gap-1.5 rounded-full border border-sky-400/40 bg-sky-500/20 px-2.5 py-1 text-xs font-bold text-sky-200 whitespace-nowrap",
    };

    const STATUS_BADGE_CLASSES = {
        "In Progress": "inline-flex items-center rounded-full border border-sky-400/40 bg-sky-500/20 px-2.5 py-1 text-xs font-bold text-sky-200 whitespace-nowrap",
        Pending: "inline-flex items-center rounded-full border border-amber-400/40 bg-amber-500/20 px-2.5 py-1 text-xs font-bold text-amber-200 whitespace-nowrap",
    };

    const CONNECTION_ONLINE_CLASS = "inline-flex items-center gap-2 rounded-full border border-emerald-400/40 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-200";
    const CONNECTION_OFFLINE_CLASS = "inline-flex items-center gap-2 rounded-full border border-amber-400/40 bg-amber-500/15 px-3 py-1 text-xs font-semibold text-amber-200";

    function localTodayIso() {
        const bodyToday = document.body.dataset.today;
        if (bodyToday && /^\d{4}-\d{2}-\d{2}$/.test(bodyToday)) {
            return bodyToday;
        }
        const now = new Date();
        const year = now.getFullYear();
        const month = String(now.getMonth() + 1).padStart(2, "0");
        const day = String(now.getDate()).padStart(2, "0");
        return `${year}-${month}-${day}`;
    }

    function createTaskDisplayComponent() {
        return {
            init() {
                const display = this.$el || document.querySelector("[data-task-display]");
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
                        && ["Red", "Orange", "Yellow", "Blue"].includes(task.priority_level)
                        && typeof task.planned_start === "string"
                        && typeof task.planned_end === "string"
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
                    if (Number.isNaN(date.getTime())) return value;
                    const parts = new Intl.DateTimeFormat("en-CA", {
                        timeZone: "Asia/Manila",
                        year: "numeric",
                        month: "2-digit",
                        day: "2-digit",
                        hour: "2-digit",
                        minute: "2-digit",
                        hour12: false,
                    }).formatToParts(date);
                    const map = {};
                    for (const part of parts) map[part.type] = part.value;
                    return `${map.year}-${map.month}-${map.day} ${map.hour}:${map.minute} (UTC+08:00)`;
                }

                function addCell(row, value, className = "") {
                    const cell = document.createElement("td");
                    if (className) cell.className = className;
                    cell.textContent = value;
                    row.append(cell);
                    return cell;
                }

                function makeBadge(text, className) {
                    const badge = document.createElement("span");
                    badge.className = className;
                    badge.textContent = text;
                    return badge;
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
                    const todayStr = localTodayIso();
                    const status = statusFilter.value;
                    const query = crewSearch.value.trim().toLocaleLowerCase();
                    const visibleTasks = state.tasks.filter((task) => matchesFilters(task, status, query));
                    const fragment = document.createDocumentFragment();
                    for (const task of visibleTasks) {
                        const row = document.createElement("tr");
                        row.className = "hover:bg-slate-800/45 transition-colors";

                        const priorityCell = document.createElement("td");
                        const priority = makeBadge(
                            task.priority_level,
                            PRIORITY_BADGE_CLASSES[task.priority_level] || PRIORITY_BADGE_CLASSES.Blue,
                        );
                        priorityCell.append(priority);
                        row.append(priorityCell);

                        addCell(row, task.description, "font-semibold text-white");
                        addCell(row, task.request_number, "font-mono text-xs sm:text-sm text-cpu-gold whitespace-nowrap");
                        addCell(row, task.crew_names.join(", "), "text-slate-200");
                        addCell(row, formatTimestamp(task.planned_start), "text-slate-300 tabular-nums whitespace-nowrap");
                        addCell(row, formatTimestamp(task.planned_end), "text-slate-300 tabular-nums whitespace-nowrap");

                        const statusCell = document.createElement("td");
                        const statusWrap = document.createElement("div");
                        statusWrap.className = "flex flex-wrap items-center gap-1.5";
                        statusWrap.append(
                            makeBadge(
                                task.status,
                                STATUS_BADGE_CLASSES[task.status]
                                    || "inline-flex items-center rounded-full border border-slate-600 bg-slate-800 px-2.5 py-1 text-xs font-bold text-slate-200 whitespace-nowrap",
                            ),
                        );
                        const endMs = Date.parse(task.planned_end);
                        const isOverdue = task.is_overdue === true || (Number.isFinite(endMs) && endMs < Date.now() && task.status !== "Finished");
                        if (isOverdue) {
                            statusWrap.append(
                                makeBadge(
                                    "Overdue",
                                    "inline-flex items-center rounded-full border border-red-400/50 bg-red-500/25 px-2.5 py-1 text-xs font-bold text-red-100 whitespace-nowrap",
                                ),
                            );
                        }
                        statusCell.append(statusWrap);
                        row.append(statusCell);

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
                    connectionState.className = isOffline ? CONNECTION_OFFLINE_CLASS : CONNECTION_ONLINE_CLASS;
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
            },
        };
    }

    document.addEventListener("alpine:init", () => {
        if (window.Alpine) {
            window.Alpine.data("taskDisplay", createTaskDisplayComponent);
        }
    });

    if (window.Alpine && typeof window.Alpine.data === "function") {
        window.Alpine.data("taskDisplay", createTaskDisplayComponent);
    }
})();
