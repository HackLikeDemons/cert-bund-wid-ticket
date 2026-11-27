"use strict";

(function () {
    const $ = (id) => document.getElementById(id);

    const WID_URL_PATTERN =
        /^https:\/\/wid\.cert-bund\.de\/\S*[?&]name=WID-SEC-\d{4}-\d+/i;

    const SEVERITY_CLASSES = {
        kritisch: "sev-critical",
        hoch: "sev-high",
        mittel: "sev-medium",
        niedrig: "sev-low",
    };

    const el = {
        form: $("generateForm"),
        widUrl: $("widUrl"),
        generate: $("generateButton"),
        clear: $("clearButton"),
        status: $("status"),
        empty: $("emptyState"),
        result: $("result"),
        severity: $("severityBadge"),
        cvss: $("cvssValue"),
        title: $("summaryTitle"),
        vendors: $("vendorList"),
        attackRow: $("attackRow"),
        exploitRow: $("exploitRow"),
        exploit: $("exploitInfo"),
        kevBadge: $("kevBadge"),
        assessment: $("assessment"),
        assessmentLabel: $("assessmentLabel"),
        assessmentReasons: $("assessmentReasons"),
        assessmentCaveats: $("assessmentCaveats"),
        epssRow: $("epssRow"),
        epss: $("epssInfo"),
        cweRow: $("cweRow"),
        cwes: $("cweList"),
        attack: $("attackInfo"),
        cves: $("cveList"),
        copyCves: $("copyCvesButton"),
        products: $("productList"),
        fixed: $("fixedInfo"),
        references: $("referenceInfo"),
        portalLink: $("portalLink"),
        csafLink: $("csafLink"),
        csafUrl: $("csafUrl"),
        ticket: $("ticket"),
        ticketLength: $("ticketLength"),
    };

    const CVE_CHIPS_MAX = 12;

    let busy = false;
    let allCves = [];

    // --- Anzeige ------------------------------------------------------------

    function showStatus(message, type) {
        el.status.textContent = message || "";
        el.status.className = message ? `status status-${type}` : "status";
    }

    function updateTicketLength() {
        const count = el.ticket.value.length;
        el.ticketLength.textContent =
            `${count.toLocaleString("de-DE")} Zeichen`;
    }

    function updateClearButton() {
        el.clear.hidden = !el.widUrl.value && el.result.hidden;
    }

    function fillList(list, items, className, limit) {
        list.replaceChildren();

        const shown = limit ? items.slice(0, limit) : items;

        for (const item of shown) {
            const li = document.createElement("li");
            li.textContent = item;
            if (className) li.className = className;
            list.appendChild(li);
        }

        if (shown.length < items.length) {
            const li = document.createElement("li");
            li.className = "muted";
            li.textContent = `+ ${items.length - shown.length} weitere`;
            list.appendChild(li);
        }

        if (!items.length) {
            const li = document.createElement("li");
            li.className = "muted";
            li.textContent = "Nicht angegeben";
            list.appendChild(li);
        }
    }

    const SSVC_LABELS = {
        active: "aktiv ausgenutzt",
        poc: "Proof of Concept verfügbar",
        none: "keine Ausnutzung bekannt",
    };

    function describeKev(info) {
        if (!info) return "";

        const stand = info.catalogVersion ? ` (Stand ${info.catalogVersion})` : "";

        switch (info.status) {
            case "listed":
                return `KEV: ja (${info.cves.join(", ")})` +
                    (info.ransomware ? ", Nutzung durch Ransomware bekannt" : "");
            case "none":
                return `KEV: kein Eintrag${stand}`;
            case "unavailable":
                return "KEV: Abfrage fehlgeschlagen";
            default:
                return "";
        }
    }

    function describeSsvc(entries) {
        // Nur die schwerwiegendste Einschätzung je Stufe zusammenfassen.
        for (const level of ["active", "poc", "none"]) {
            const cves = entries.filter((e) => e.value === level).map((e) => e.cve);
            if (cves.length) {
                const which = level === "none" && cves.length > 3
                    ? `${cves.length} CVEs`
                    : cves.join(", ");
                return `SSVC: ${SSVC_LABELS[level]} (${which})`;
            }
        }
        return "";
    }

    function describeEpss(info) {
        if (!info) return "";

        switch (info.status) {
            case "ok":
                return `${info.level}: ${info.text} (${info.maxCve})`;
            case "none":
                return "Keine Werte vorhanden";
            case "unavailable":
                return "Abfrage fehlgeschlagen";
            default:
                return "";
        }
    }

    function renderAssessment(a) {
        el.assessment.className = `assessment assessment-${a.level}`;
        el.assessmentLabel.textContent = a.label;
        el.assessmentReasons.replaceChildren(...a.reasons.map((reason) => {
            const li = document.createElement("li");
            li.textContent = reason;
            return li;
        }));
        el.assessmentCaveats.textContent = a.caveats.length
            ? `Achtung: ${a.caveats.join(", ")}.`
            : "";
        el.assessmentCaveats.hidden = !a.caveats.length;
    }

    function renderResult(result, widUrl) {
        const s = result.summary;

        renderAssessment(s.assessment);

        el.severity.textContent = s.severity;
        el.severity.className =
            `badge ${SEVERITY_CLASSES[s.severity] || "sev-none"}`;
        // "9.8 (CVSS 3.1)" -> "CVSS 3.1: 9.8"
        el.cvss.textContent =
            s.cvss === "Nicht angegeben"
                ? "kein CVSS-Wert"
                : s.cvss.replace(/^([\d.]+) \(CVSS ([^)]+)\)$/, "CVSS $2: $1") +
                  (s.cvssSource ? " (CVE.org)" : "");
        el.cvss.title = s.cvssSource
            ? `Das BSI liefert keinen CVSS-Wert. Wert aus dem CVE-Datensatz (${s.cvssSource}).`
            : "";
        el.title.textContent = s.title;
        el.vendors.textContent = s.vendors.join(", ") || "Nicht angegeben";
        const kevListed = s.exploitation?.status === "listed";
        const ssvcActive = s.ssvc.some((e) => e.value === "active");
        const exploitLines = [describeKev(s.exploitation), describeSsvc(s.ssvc)]
            .filter(Boolean);

        el.exploit.replaceChildren(...exploitLines.flatMap((line, i) =>
            i ? [document.createElement("br"), line] : [line]));
        el.exploit.className = kevListed || ssvcActive ? "text-danger" : "";
        el.exploitRow.hidden = !exploitLines.length;
        el.kevBadge.hidden = !kevListed;

        const epssText = describeEpss(s.epss);
        el.epss.textContent = epssText;
        el.epss.className = s.epss?.level === "hoch" ? "text-danger" : "";
        el.epss.title = s.epss?.status === "ok"
            ? "Wahrscheinlichkeit, dass die Lücke in den nächsten 30 Tagen angegriffen wird " +
              "(FIRST EPSS). hoch ab 10 %, erhöht ab 1 %."
            : "";
        el.epssRow.hidden = !epssText;

        fillList(el.cwes, s.cwes.map((c) => (c.name ? `${c.id}: ${c.name}` : c.id)), "", 4);
        el.cweRow.hidden = !s.cwes.length;

        el.attack.textContent = s.attack || "";
        el.attackRow.hidden = !s.attack;
        allCves = s.cves;
        const highlighted = new Set(s.highlighted);
        const ordered = [...s.highlighted, ...s.cves.filter((c) => !highlighted.has(c))];
        fillList(el.cves, ordered, "chip", CVE_CHIPS_MAX);
        el.copyCves.hidden = s.cves.length <= CVE_CHIPS_MAX;
        el.copyCves.textContent = `Alle ${s.cves.length} CVEs kopieren`;
        fillList(el.products, s.affectedProducts, "", 6);
        el.fixed.textContent = s.fixedProducts.length
            ? s.fixedProducts.join(", ")
            : "Nicht angegeben";
        el.references.textContent =
            s.referenceCount === 1 ? "1 externe Referenz" : `${s.referenceCount} externe Referenzen`;

        el.portalLink.href = widUrl;
        el.csafLink.href = result.csafUrl;
        el.csafUrl.value = result.csafUrl;

        el.ticket.value = result.ticket;
        updateTicketLength();

        el.empty.hidden = true;
        el.result.hidden = false;
        updateClearButton();
    }

    function setBusy(state) {
        busy = state;
        el.generate.disabled = state;
        el.generate.classList.toggle("is-loading", state);
        el.form.setAttribute("aria-busy", String(state));
    }

    // --- Aktionen -----------------------------------------------------------

    async function generateTicket() {
        const widUrl = el.widUrl.value.trim();

        if (busy) return;

        if (!widUrl) {
            showStatus("Bitte eine WID-URL eingeben.", "error");
            el.widUrl.focus();
            return;
        }

        setBusy(true);
        showStatus("CSAF-Daten werden beim BSI abgerufen …", "info");

        try {
            const response = await fetch("generate", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ widUrl }),
            });

            let result;

            try {
                result = await response.json();
            } catch {
                throw new Error(
                    `Unerwartete Antwort vom Server (HTTP ${response.status}).`
                );
            }

            if (!result.success) {
                throw new Error(result.error || "Unbekannter Fehler.");
            }

            renderResult(result, widUrl);
            showStatus("Ticket erzeugt.", "success");
        } catch (error) {
            showStatus(
                error instanceof TypeError
                    ? "Der Server ist nicht erreichbar."
                    : error.message,
                "error"
            );
        } finally {
            setBusy(false);
        }
    }

    // navigator.clipboard gibt es nur in "secure contexts" (HTTPS oder
    // localhost). Im Docker-Betrieb über http://<host>:<port> greift daher
    // der Fallback über eine Textauswahl.
    async function copyToClipboard(text) {
        if (navigator.clipboard && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(text);
                return;
            } catch {
                // z. B. verweigerte Berechtigung -> Fallback versuchen
            }
        }

        const helper = document.createElement("textarea");
        helper.value = text;
        helper.setAttribute("readonly", "");
        helper.style.position = "fixed";
        helper.style.opacity = "0";
        document.body.appendChild(helper);
        helper.select();

        const ok = document.execCommand("copy");
        helper.remove();

        if (!ok) throw new Error("copy failed");
    }

    async function copyValue(value, button, successMessage) {
        if (!value.trim()) return;

        try {
            await copyToClipboard(value);
            flashButton(button, "Kopiert");
            showStatus(successMessage, "success");
        } catch {
            showStatus(
                "Kopieren nicht möglich. Bitte den Text manuell markieren und kopieren.",
                "error"
            );
        }
    }

    function flashButton(button, text) {
        const label = [...button.childNodes].find(
            (node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim()
        );

        if (!label || button.dataset.flashing) return;

        const original = label.textContent;
        button.dataset.flashing = "1";
        button.classList.add("is-done");
        label.textContent = ` ${text}`;

        window.setTimeout(() => {
            label.textContent = original;
            button.classList.remove("is-done");
            delete button.dataset.flashing;
        }, 1500);
    }

    function downloadTicket() {
        const ticket = el.ticket.value.trim();

        if (!ticket) return;

        const titleLine = ticket.split("\n").find((line) => line.startsWith("VULN - "));
        const fileName =
            (titleLine || "")
                .replace(/^VULN\s*-\s*/i, "")
                .replace(/[^a-zA-Z0-9äöüÄÖÜß_-]+/g, "-")
                .replace(/^-+|-+$/g, "")
                .substring(0, 100) || "vulnerability-ticket";

        const url = URL.createObjectURL(
            new Blob([ticket], { type: "text/plain;charset=utf-8" })
        );
        const link = document.createElement("a");

        link.href = url;
        link.download = `${fileName}.txt`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);

        showStatus("Ticket wurde als Textdatei heruntergeladen.", "success");
    }

    function clearForm() {
        el.widUrl.value = "";
        el.ticket.value = "";
        el.csafUrl.value = "";
        el.result.hidden = true;
        el.empty.hidden = false;
        updateTicketLength();
        updateClearButton();
        showStatus("");
        el.widUrl.focus();
    }

    // --- Ereignisse ---------------------------------------------------------

    el.form.addEventListener("submit", (event) => {
        event.preventDefault();
        generateTicket();
    });

    el.widUrl.addEventListener("input", updateClearButton);

    el.widUrl.addEventListener("paste", () => {
        // Wert steht erst nach dem Paste-Event im Feld.
        window.setTimeout(() => {
            if (WID_URL_PATTERN.test(el.widUrl.value.trim())) generateTicket();
        }, 0);
    });

    el.ticket.addEventListener("input", updateTicketLength);
    el.clear.addEventListener("click", clearForm);
    $("downloadButton").addEventListener("click", downloadTicket);

    $("copyTicketButton").addEventListener("click", (event) =>
        copyValue(el.ticket.value, event.currentTarget,
            "Ticket wurde in die Zwischenablage kopiert.")
    );

    el.copyCves.addEventListener("click", (event) =>
        copyValue(allCves.join("\n"), event.currentTarget,
            `${allCves.length} CVEs wurden in die Zwischenablage kopiert.`)
    );

    $("copyCsafButton").addEventListener("click", (event) =>
        copyValue(el.csafUrl.value, event.currentTarget,
            "CSAF-URL wurde in die Zwischenablage kopiert.")
    );

    updateTicketLength();
    updateClearButton();
})();
