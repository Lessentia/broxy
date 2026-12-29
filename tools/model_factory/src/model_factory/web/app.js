"use strict";

/* Broxy Model Factory н/д Local Zero-Trace Dashboard UI
 * Strict XSS discipline: builds all DOM nodes via createElement + textContent
 * and all charts via createElementNS.
 */

(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";

  const TRACK_LABELS = {
    "": "Все",
    gate2_152fz: "Gate 2 · 152-ФЗ",
    secrets_bitwarden: "Секреты · Bitwarden",
    visual_ocr: "Визуальный · OCR",
    data_distillation: "Синтетика · Zero-CoT",
  };

  const VERDICT_LABELS = {
    "": "Все",
    PROMOTE_CANDIDATE: "PROMOTE_CANDIDATE",
    HOLD: "HOLD",
    DROP: "DROP",
    BASELINE_CHAMPION: "BASELINE_CHAMPION",
  };

  const VERDICT_RU = {
    PROMOTE_CANDIDATE: "Готов к выкладке",
    HOLD: "На доработке (HOLD)",
    DROP: "Отброшено (DROP)",
    BASELINE_CHAMPION: "Текущий чемпион",
  };

  const VERDICT_BADGE_CLASS = {
    PROMOTE_CANDIDATE: "badge badge-promote",
    HOLD: "badge badge-hold",
    DROP: "badge badge-drop",
    BASELINE_CHAMPION: "badge badge-champion",
  };

  const BACKEND_LABELS = {
    vint_cpu: "CPU Vint",
    colab_t4: "Colab T4",
    colab_l4: "Colab L4",
    colab_a100: "Colab A100",
  };

  const STATUS_LABELS = {
    ready: "Готово к запуску",
    in_progress_external: "Идёт во внешнем контуре",
    queued: "В очереди",
    done: "Выполнено",
    dropped: "Отброшено",
  };

  const PRIORITY_GROUP_TITLES = {
    P0: "P0 · Главный приоритет",
    P1: "P1 · Следующая волна",
    P2: "P2 · Резерв и улучшения",
    ARCHIVED: "Отброшенные с триггером возврата",
  };

  const state = {
    activeTab: "overview",
    overview: null,
    experiments: [],
    selectedExperimentId: null,
    expTrackFilter: "",
    expVerdictFilter: "",
    backlogItems: [],
    backlogPrioFilter: "",
    backlogTrackFilter: "",
    colabStatus: null,
  };

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="factory-csrf"]');
    return meta ? String(meta.getAttribute("content") || "") : "";
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, val] of Object.entries(props)) {
        if (val === null || val === undefined || val === false) {
          continue;
        }
        if (key === "className") {
          node.className = String(val);
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (key === "dataset" && typeof val === "object") {
          for (const [dk, dv] of Object.entries(val)) {
            node.dataset[dk] = String(dv);
          }
        } else if (key === "onClick" && typeof val === "function") {
          node.addEventListener("click", val);
        } else if (key === "type" || key === "value" || key === "disabled") {
          node[key] = val;
        } else {
          node.setAttribute(key, String(val));
        }
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) {
        continue;
      }
      if (Array.isArray(child)) {
        for (const nested of child) {
          if (nested !== null && nested !== undefined && nested !== false) {
            node.appendChild(
              typeof nested === "string" ? document.createTextNode(nested) : nested
            );
          }
        }
      } else if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function svgEl(tag, attrs, textValue) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [key, val] of Object.entries(attrs)) {
        if (val !== null && val !== undefined) {
          node.setAttribute(key, String(val));
        }
      }
    }
    if (textValue !== null && textValue !== undefined) {
      node.textContent = String(textValue);
    }
    return node;
  }

  function formatTrainingDurationPill(rawSeconds) {
    const secs = Number(rawSeconds);
    if (!Number.isFinite(secs) || secs <= 0) {
      return "Время: н/д";
    }
    if (secs < 60) {
      const rounded = Number(secs.toFixed(2));
      if (rounded >= 60) {
        return "1 мин";
      }
      if (rounded <= 0) {
        return "<0.01 сек";
      }
      return `${rounded} сек`;
    }
    return `${Math.round(secs / 60)} мин`;
  }

  function showToast(message, tone) {
    const slot = document.getElementById("toast-slot");
    if (!slot) {
      return;
    }
    clearNode(slot);
    const toneClass =
      tone === "ok"
        ? "toast toast-ok"
        : tone === "warn"
        ? "toast toast-warn"
        : tone === "err"
        ? "toast toast-err"
        : "toast";
    const closeBtn = el("button", {
      type: "button",
      className: "btn btn-secondary",
      text: "Скрыть",
      onClick: () => clearNode(slot),
    });
    slot.appendChild(el("div", { className: toneClass }, el("span", { text: message }), closeBtn));
  }

  async function apiGet(path) {
    const resp = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const code = data && data.error ? data.error : `http_${resp.status}`;
      const err = new Error(code);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  async function apiPost(path, payload) {
    const resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "X-Factory-Token": getCsrfToken(),
        ...(payload ? { "Content-Type": "application/json" } : {}),
      },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      const code = data && data.error ? data.error : `http_${resp.status}`;
      const err = new Error(code);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function fmtOptNum(val, suffix, digits) {
    if (val === null || val === undefined || Number.isNaN(Number(val))) {
      return "н/д";
    }
    const fixed = digits !== undefined ? Number(val).toFixed(digits) : String(val);
    return suffix ? `${fixed}${suffix}` : fixed;
  }

  function fmtOptPct(val) {
    if (val === null || val === undefined || Number.isNaN(Number(val))) {
      return "н/д";
    }
    return `${(Number(val) * 100).toFixed(1)}%`;
  }

  function badgeClassForVerdict(verdict) {
    return VERDICT_BADGE_CLASS[verdict] || "badge badge-neutral";
  }

  function prioClass(priority) {
    if (priority === "P0") return "prio-badge prio-p0";
    if (priority === "P1") return "prio-badge prio-p1";
    if (priority === "P2") return "prio-badge prio-p2";
    return "prio-badge prio-archived";
  }

  // -------------------------------------------------------------------------
  // Tab switching
  // -------------------------------------------------------------------------
  function setActiveTab(tabId) {
    state.activeTab = tabId;
    const buttons = document.querySelectorAll(".tab-btn");
    buttons.forEach((btn) => {
      const isCurrent = btn.dataset.tab === tabId;
      btn.classList.toggle("is-active", isCurrent);
      btn.setAttribute("aria-selected", isCurrent ? "true" : "false");
    });
    const panels = document.querySelectorAll(".tab-panel");
    panels.forEach((panel) => {
      panel.classList.toggle("is-active", panel.id === `panel-${tabId}`);
    });
  }

  // -------------------------------------------------------------------------
  // Tab 1: Overview
  // -------------------------------------------------------------------------
  function renderOverview() {
    const data = state.overview;
    if (!data) {
      return;
    }
    renderTopbarShield(data.zero_trace_shield);
    renderChampionBanner(data.champion);
    renderOverviewKpis(data);
    renderGate2Chart(data.gate2_series || []);
    renderBudgetChart(data.nightly_forecast, data.distillation_summary);
    renderNextSteps(data.next_steps || []);
    renderLadderAndSync(data.ladder || [], data.sync_status || []);
  }

  function renderTopbarShield(shield) {
    const node = document.getElementById("topbar-shield");
    if (!node || !shield) {
      return;
    }
    const hostPort = shield.bound_port ? `${shield.bind_host}:${shield.bound_port}` : shield.bind_host;
    node.textContent = `${hostPort} · Zero-Trace (${shield.real_pii_count} ПДн)`;
  }

  function renderChampionBanner(champion) {
    const host = document.getElementById("champion-banner");
    if (!host) return;
    clearNode(host);

    if (!champion) {
      host.appendChild(el("h2", { className: "champion-title", text: "Текущий чемпион ещё не назначен" }));
      host.appendChild(
        el("p", {
          className: "champion-sub",
          text: "Добавьте первый проверенный эксперимент в реестр, чтобы зафиксировать базовую точку сравнения.",
        })
      );
      return;
    }

    const km = champion.key_metrics || {};
    const openBtn = el("button", {
      type: "button",
      className: "btn btn-link",
      text: "Открыть карточку чемпиона",
      onClick: () => {
        state.selectedExperimentId = champion.experiment_id;
        setActiveTab("experiments");
        renderExperimentsList();
        renderExperimentDetail();
      },
    });

    const topRow = el(
      "div",
      { className: "champion-top" },
      el(
        "div",
        null,
        el("span", { className: "badge badge-champion", text: "ТЕКУЩИЙ ЧЕМПИОН" }),
        el("h2", { className: "champion-title", text: champion.name_ru }),
        el("p", { className: "champion-copy", text: champion.user_value_ru }),
        el("p", { className: "champion-sub", text: champion.after_summary_ru })
      ),
      openBtn
    );

    const chips = [
      `Утечки canary: ${fmtOptNum(km.canary_recall_leaks)}`,
      `Ложные на чистых: ${fmtOptNum(km.canary_clean_fp)}`,
      `Быстрый выход: ${fmtOptPct(km.canary_clean_fast_exit_rate)}`,
      `Размер: ${fmtOptNum(km.model_size_mib, " MiB", 1)}`,
      `Пик RAM: ${fmtOptNum(km.vmhwm_mib, " MiB", 1)}`,
    ];
    if (champion.artifact_sha256) {
      chips.push(`SHA-256: ${champion.artifact_sha256.slice(0, 12)}`);
    }

    const chipRow = el(
      "div",
      { className: "champion-metrics" },
      chips.map((txt) => el("span", { className: "metric-chip mono", text: txt }))
    );

    host.appendChild(topRow);
    host.appendChild(chipRow);
  }

  function renderOverviewKpis(data) {
    const host = document.getElementById("overview-kpis");
    if (!host) return;
    clearNode(host);

    const quota = data.quota;
    const forecast = data.nightly_forecast || {};
    const distill = data.distillation_summary || {};
    const counts = data.counts || {};
    const verdicts = counts.by_verdict || {};
    const ladder = data.ladder || [];

    const colabVal = quota ? `${Number(quota.balance_cu).toFixed(2)} CU` : "Нет данных";
    const colabSub = quota
      ? `Активных VM: ${quota.active_assignments} · Сверх резерва 25 CU: ${fmtOptNum(forecast.spendable_cu, " CU", 2)} (T4: ${fmtOptNum(forecast.t4_cycles_remaining)}, L4: ${fmtOptNum(forecast.l4_cycles_remaining)})`
      : "Нажмите «Обновить баланс Colab» во вкладке 4";

    const kpi1 = el(
      "article",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "Баланс Colab CU и VM" }),
      el("div", { className: "kpi-value mono", text: colabVal }),
      el("div", { className: "kpi-sub", text: colabSub })
    );

    const kpi2 = el(
      "article",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "DeepSeek Zero-CoT" }),
      el("div", { className: "kpi-value mono", text: `$${Number(distill.total_cost_usd || 0).toFixed(4)}` }),
      el("div", {
        className: "kpi-sub",
        text: `$${Number(distill.usd_per_1k_accepted || 0.1037).toFixed(4)} / 1k триплетов · цикл ($${Number(distill.typical_cycle_usd || 0.2074).toFixed(4)}) · 0 сохр. цепочек`,
      })
    );

    const kpi3 = el(
      "article",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "Эксперименты по вердиктам" }),
      el("div", { className: "kpi-value mono", text: String(counts.total_experiments || 0) }),
      el(
        "div",
        { className: "verdict-chips" },
        el("span", { className: "badge badge-champion", text: `Чемпион: ${verdicts.BASELINE_CHAMPION || 0}` }),
        el("span", { className: "badge badge-promote", text: `Кандидат: ${verdicts.PROMOTE_CANDIDATE || 0}` }),
        el("span", { className: "badge badge-hold", text: `HOLD: ${verdicts.HOLD || 0}` }),
        el("span", { className: "badge badge-drop", text: `DROP: ${verdicts.DROP || 0}` })
      )
    );

    const stepSummary = ladder.map((s) => `С${s.step}: ${s.status_ru}`).join(" · ");
    const readySteps = ladder.filter((s) => s.status === "ready" || s.status === "enabled").length;
    const kpi4 = el(
      "article",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: "Ступеньки 1 / 2 / 3" }),
      el("div", { className: "kpi-value mono", text: `${readySteps} / 3` }),
      el("div", { className: "kpi-sub", text: stepSummary || "Ступень 1 активна" })
    );

    host.appendChild(kpi1);
    host.appendChild(kpi2);
    host.appendChild(kpi3);
    host.appendChild(kpi4);
  }

  function renderGate2Chart(series) {
    const host = document.getElementById("chart-gate2");
    if (!host) return;
    clearNode(host);

    const width = 560;
    const height = 248;
    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      role: "img",
      "aria-label": "График Gate 2: до и после",
      class: "chart-svg",
    });
    svg.appendChild(svgEl("rect", { x: 0, y: 0, width, height, rx: 12, fill: "#faf9f5" }));

    if (!series.length) {
      svg.appendChild(
        svgEl(
          "text",
          { x: width / 2, y: height / 2, "text-anchor": "middle", fill: "#64748b", "font-size": 13 },
          "Нет прогонов трека Gate 2 · 152-ФЗ"
        )
      );
      host.appendChild(svg);
      return;
    }

    const items = series.slice(-6);
    let maxVal = 10;
    for (const item of items) {
      for (const k of ["canary_recall_leaks", "canary_clean_fp", "baseline_recall_leaks"]) {
        if (typeof item[k] === "number" && item[k] > maxVal) {
          maxVal = item[k];
        }
      }
    }
    const maxScale = Math.max(10, Math.ceil(maxVal / 5) * 5);

    const padLeft = 40;
    const padRight = 18;
    const padTop = 36;
    const padBottom = 56;
    const plotW = width - padLeft - padRight;
    const plotH = height - padTop - padBottom;

    // Legend
    const legend = [
      { x: 40, color: "#94a3b8", label: "Утечки (до)" },
      { x: 145, color: "#2563eb", label: "Утечки (после)" },
      { x: 270, color: "#d97706", label: "Ложные (чистые)" },
    ];
    for (const lg of legend) {
      svg.appendChild(svgEl("rect", { x: lg.x, y: 10, width: 10, height: 10, rx: 2, fill: lg.color }));
      svg.appendChild(svgEl("text", { x: lg.x + 15, y: 19, fill: "#334155", "font-size": 11 }, lg.label));
    }

    for (let t = 0; t <= 4; t += 1) {
      const val = Math.round((maxScale * t) / 4);
      const y = padTop + plotH - (plotH * t) / 4;
      svg.appendChild(
        svgEl("line", {
          x1: padLeft,
          y1: y.toFixed(1),
          x2: width - padRight,
          y2: y.toFixed(1),
          stroke: "#e2e0d6",
          "stroke-width": 1,
        })
      );
      svg.appendChild(
        svgEl("text", { x: padLeft - 6, y: (y + 4).toFixed(1), "text-anchor": "end", fill: "#64748b", "font-size": 10 }, val)
      );
    }

    const slotW = plotW / items.length;
    const barW = Math.min(20, Math.max(10, slotW * 0.22));

    items.forEach((item, idx) => {
      const cx = padLeft + slotW * idx + slotW / 2;
      const bars = [
        { val: item.baseline_recall_leaks, dx: -barW - 2, color: "#94a3b8" },
        { val: item.canary_recall_leaks, dx: 0, color: "#2563eb" },
        { val: item.canary_clean_fp, dx: barW + 2, color: "#d97706" },
      ];
      for (const b of bars) {
        if (typeof b.val !== "number") continue;
        const barH = (b.val / maxScale) * plotH;
        const x = cx + b.dx - barW / 2;
        const y = padTop + plotH - barH;
        svg.appendChild(
          svgEl("rect", {
            x: x.toFixed(1),
            y: y.toFixed(1),
            width: barW.toFixed(1),
            height: Math.max(2, barH).toFixed(1),
            rx: 3,
            fill: b.color,
          })
        );
        svg.appendChild(
          svgEl(
            "text",
            {
              x: (x + barW / 2).toFixed(1),
              y: Math.max(padTop + 10, y - 4).toFixed(1),
              "text-anchor": "middle",
              fill: "#1e293b",
              "font-size": 10,
              "font-weight": 700,
            },
            b.val
          )
        );
      }
      svg.appendChild(
        svgEl(
          "text",
          { x: cx.toFixed(1), y: height - 30, "text-anchor": "middle", fill: "#1e293b", "font-size": 10, "font-weight": 600 },
          item.short_label || item.experiment_id
        )
      );
      svg.appendChild(
        svgEl("text", { x: cx.toFixed(1), y: height - 15, "text-anchor": "middle", fill: "#64748b", "font-size": 9 }, item.verdict)
      );
    });

    host.appendChild(svg);
  }

  function renderBudgetChart(forecast, distill) {
    const host = document.getElementById("chart-budget");
    if (!host) return;
    clearNode(host);

    const f = forecast || {};
    const d = distill || {};
    const width = 560;
    const height = 248;
    const svg = svgEl("svg", {
      viewBox: `0 0 ${width} ${height}`,
      role: "img",
      "aria-label": "Баланс Colab GPU и экономика ночного цикла",
      class: "chart-svg",
    });
    svg.appendChild(svgEl("rect", { x: 0, y: 0, width, height, rx: 12, fill: "#faf9f5" }));

    const reserve = Number(f.reserve_cu ?? 25.0);
    const balance = f.balance_cu === null || f.balance_cu === undefined ? null : Number(f.balance_cu);
    const spendable = f.spendable_cu === null || f.spendable_cu === undefined ? null : Number(f.spendable_cu);
    const barX = 24;
    const barW = width - 48;
    const totalRef = Math.max(reserve * 1.5, balance || 0, 100);
    const resShown = balance !== null ? Math.min(balance, reserve) : 0;
    const spendShown = balance !== null ? Math.max(0, balance - reserve) : 0;
    const resW = (resShown / totalRef) * barW;
    const spendW = (spendShown / totalRef) * barW;

    const titleText =
      balance !== null
        ? `Баланс Colab: ${balance.toFixed(2)} CU (резерв ${reserve.toFixed(0)} CU · доступно ${spendable !== null ? spendable.toFixed(2) + " CU" : "н/д"})`
        : `Баланс Colab: нет данных (резерв ${reserve.toFixed(0)} CU)`;
    svg.appendChild(svgEl("text", { x: 24, y: 26, fill: "#1e293b", "font-size": 12, "font-weight": 700 }, titleText));

    svg.appendChild(svgEl("rect", { x: barX, y: 38, width: barW, height: 24, rx: 6, fill: "#e5e7eb" }));
    if (resW > 0) {
      svg.appendChild(svgEl("rect", { x: barX, y: 38, width: resW.toFixed(1), height: 24, rx: 6, fill: "#f59e0b" }));
    }
    if (spendW > 0) {
      svg.appendChild(
        svgEl("rect", { x: (barX + resW).toFixed(1), y: 38, width: spendW.toFixed(1), height: 24, rx: 4, fill: "#10b981" })
      );
    }

    svg.appendChild(svgEl("text", { x: 24, y: 80, fill: "#92400e", "font-size": 10 }, `■ Неснижаемый резерв (${reserve.toFixed(0)} CU)`));
    svg.appendChild(
      svgEl(
        "text",
        { x: 235, y: 80, fill: "#047857", "font-size": 10 },
        `■ Доступно на прогоны (${spendable !== null ? spendable.toFixed(2) + " CU" : "н/д"})`
      )
    );

    const t4Cycles = f.t4_cycles_remaining;
    const l4Cycles = f.l4_cycles_remaining;
    const t4BarW = Math.min(210, Math.max(6, Number(t4Cycles || 0) * 4));
    const l4BarW = Math.min(210, Math.max(6, Number(l4Cycles || 0) * 10));

    svg.appendChild(
      svgEl("text", { x: 24, y: 116, fill: "#334155", "font-size": 11, "font-weight": 600 }, "Colab T4 (1.96 CU/ч · 1.47 CU/цикл)")
    );
    svg.appendChild(svgEl("rect", { x: 265, y: 104, width: 210, height: 16, rx: 4, fill: "#e2e8f0" }));
    svg.appendChild(svgEl("rect", { x: 265, y: 104, width: t4BarW.toFixed(1), height: 16, rx: 4, fill: "#2563eb" }));
    svg.appendChild(
      svgEl(
        "text",
        { x: 484, y: 116, fill: "#1e293b", "font-size": 11, "font-weight": 700 },
        t4Cycles === null || t4Cycles === undefined ? "н/д" : `${t4Cycles} цикл.`
      )
    );

    svg.appendChild(
      svgEl("text", { x: 24, y: 148, fill: "#334155", "font-size": 11, "font-weight": 600 }, "Colab L4 (4.82 CU/ч · 3.62 CU/цикл)")
    );
    svg.appendChild(svgEl("rect", { x: 265, y: 136, width: 210, height: 16, rx: 4, fill: "#e2e8f0" }));
    svg.appendChild(svgEl("rect", { x: 265, y: 136, width: l4BarW.toFixed(1), height: 16, rx: 4, fill: "#7c3aed" }));
    svg.appendChild(
      svgEl(
        "text",
        { x: 484, y: 148, fill: "#1e293b", "font-size": 11, "font-weight": 700 },
        l4Cycles === null || l4Cycles === undefined ? "н/д" : `${l4Cycles} цикл.`
      )
    );

    svg.appendChild(
      svgEl("rect", { x: 24, y: 174, width: barW, height: 54, rx: 8, fill: "#ffffff", stroke: "#e4e2da" })
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 38, y: 196, fill: "#0f172a", "font-size": 11, "font-weight": 700 },
        `Цикл DeepSeek Zero-CoT: $${Number(f.usd_per_cycle ?? 0.2074).toFixed(4)} (${f.accepted_triplets_per_cycle ?? 2000} принятых триплетов)`
      )
    );
    svg.appendChild(
      svgEl(
        "text",
        { x: 38, y: 215, fill: "#475569", "font-size": 11 },
        `Суточный лимит ночного плана: ${Number(f.max_cu_per_day ?? 8).toFixed(1)} CU и $${Number(f.max_usd_per_day ?? 0.5).toFixed(2)} · Всего потрачено: $${Number(d.total_cost_usd ?? 0).toFixed(4)}`
      )
    );

    host.appendChild(svg);
  }

  function renderNextSteps(steps) {
    const host = document.getElementById("overview-next-steps");
    if (!host) return;
    clearNode(host);

    if (!steps.length) {
      host.appendChild(el("p", { className: "empty-state", text: "Активных задач P0/P1 в очереди пока нет." }));
      return;
    }

    for (const item of steps) {
      const row = el(
        "div",
        { className: "step-row" },
        el(
          "div",
          { className: "step-row-top" },
          el(
            "div",
            null,
            el("span", { className: prioClass(item.priority), text: item.priority }),
            " ",
            el("strong", { text: item.title_ru })
          ),
          el("span", {
            className: "pill-tag mono",
            text: `${BACKEND_LABELS[item.backend] || item.backend} · ${item.cost_hint}`,
          })
        ),
        el("p", { text: item.detail_ru })
      );
      host.appendChild(row);
    }
  }

  function renderLadderAndSync(ladder, syncStatus) {
    const ladderHost = document.getElementById("overview-ladder");
    if (ladderHost) {
      clearNode(ladderHost);
      for (const step of ladder) {
        const badgeCls =
          step.status === "ready" || step.status === "enabled"
            ? "badge badge-promote"
            : step.status === "next"
            ? "badge badge-champion"
            : "badge badge-neutral";
        ladderHost.appendChild(
          el(
            "div",
            { className: "step-row" },
            el(
              "div",
              { className: "step-row-top" },
              el("strong", { text: step.title_ru }),
              el("span", { className: badgeCls, text: step.status_ru })
            ),
            el("p", { text: step.summary_ru })
          )
        );
      }
    }

    const syncHost = document.getElementById("overview-sync");
    if (syncHost) {
      clearNode(syncHost);
      if (!syncStatus.length) {
        syncHost.appendChild(el("p", { className: "empty-state", text: "Синхронизация внешних источников ещё не выполнялась." }));
        return;
      }
      for (const item of syncStatus) {
        const st = String(item.status || "unknown");
        const badgeCls =
          st === "ok" || st === "synced"
            ? "badge badge-promote"
            : st === "unavailable"
            ? "badge badge-hold"
            : "badge badge-neutral";
        syncHost.appendChild(
          el(
            "div",
            { className: "sync-row" },
            el("span", { className: "mono", text: item.source || item.source_id || "source" }),
            el("span", { text: item.detail || item.message || "" }),
            el("span", { className: badgeCls, text: st })
          )
        );
      }
    }
  }

  // -------------------------------------------------------------------------
  // Tab 2: Experiments & Plain-Russian 6-Section Explainer
  // -------------------------------------------------------------------------
  function renderExperimentFilters() {
    const trackHost = document.getElementById("exp-track-filters");
    const verdictHost = document.getElementById("exp-verdict-filters");

    if (trackHost) {
      clearNode(trackHost);
      for (const [val, label] of Object.entries(TRACK_LABELS)) {
        trackHost.appendChild(
          el("button", {
            type: "button",
            className: `filter-pill${state.expTrackFilter === val ? " is-selected" : ""}`,
            text: label,
            onClick: () => {
              state.expTrackFilter = val;
              renderExperimentFilters();
              loadExperiments();
            },
          })
        );
      }
    }

    if (verdictHost) {
      clearNode(verdictHost);
      for (const [val, label] of Object.entries(VERDICT_LABELS)) {
        verdictHost.appendChild(
          el("button", {
            type: "button",
            className: `filter-pill${state.expVerdictFilter === val ? " is-selected" : ""}`,
            text: label,
            onClick: () => {
              state.expVerdictFilter = val;
              renderExperimentFilters();
              loadExperiments();
            },
          })
        );
      }
    }
  }

  async function loadExperiments() {
    const params = new URLSearchParams();
    if (state.expTrackFilter) params.set("track", state.expTrackFilter);
    if (state.expVerdictFilter) params.set("verdict", state.expVerdictFilter);
    const qs = params.toString();
    const data = await apiGet(`/api/experiments${qs ? "?" + qs : ""}`);
    state.experiments = data.experiments || [];
    if (
      !state.selectedExperimentId ||
      !state.experiments.some((e) => e.experiment_id === state.selectedExperimentId)
    ) {
      state.selectedExperimentId = state.experiments.length ? state.experiments[0].experiment_id : null;
    }
    renderExperimentsList();
    renderExperimentDetail();
  }

  function renderExperimentsList() {
    const listHost = document.getElementById("exp-list");
    const countNode = document.getElementById("exp-count");
    if (countNode) countNode.textContent = String(state.experiments.length);
    if (!listHost) return;
    clearNode(listHost);

    if (!state.experiments.length) {
      listHost.appendChild(el("p", { className: "empty-state", text: "По выбранным фильтрам экспериментов нет." }));
      return;
    }

    for (const exp of state.experiments) {
      const km = exp.key_metrics || {};
      const isActive = exp.experiment_id === state.selectedExperimentId;
      const itemBtn = el(
        "button",
        {
          type: "button",
          className: `exp-item${isActive ? " is-active" : ""}`,
          onClick: () => {
            state.selectedExperimentId = exp.experiment_id;
            renderExperimentsList();
            renderExperimentDetail();
          },
        },
        el(
          "div",
          { className: "exp-item-top" },
          el("span", { className: "pill-tag", text: TRACK_LABELS[exp.track] || exp.track }),
          el("span", { className: badgeClassForVerdict(exp.verdict), text: exp.verdict })
        ),
        el("div", { className: "exp-item-title", text: exp.name_ru }),
        el(
          "div",
          { className: "exp-item-meta mono" },
          el("span", { text: exp.date_utc }),
          el("span", { text: `утечки: ${fmtOptNum(km.canary_recall_leaks)}` }),
          el("span", { text: `ложные: ${fmtOptNum(km.canary_clean_fp)}` }),
          el("span", { text: `${Number(km.cu_spent || 0).toFixed(2)} CU` })
        )
      );
      listHost.appendChild(itemBtn);
    }
  }

  function makeDeltaCell(beforeVal, afterVal, lowerIsBetter, isPct) {
    if (beforeVal === null || beforeVal === undefined || afterVal === null || afterVal === undefined) {
      return el("td", { className: "mono delta-flat", text: "н/д" });
    }
    const diff = Number(afterVal) - Number(beforeVal);
    if (Math.abs(diff) < 1e-9) {
      return el("td", { className: "mono delta-flat", text: "0" });
    }
    const improved = lowerIsBetter ? diff < 0 : diff > 0;
    const sign = diff > 0 ? "+" : "";
    const formatted = isPct
      ? `${sign}${(diff * 100).toFixed(1)} п.п.`
      : Number.isInteger(diff)
      ? `${sign}${diff}`
      : `${sign}${diff.toFixed(1)}`;
    return el("td", { className: `mono ${improved ? "delta-good" : "delta-bad"}`, text: formatted });
  }

  function renderExperimentDetail() {
    const host = document.getElementById("exp-detail");
    if (!host) return;
    clearNode(host);

    const exp = state.experiments.find((item) => item.experiment_id === state.selectedExperimentId);
    if (!exp) {
      host.appendChild(
        el("p", {
          className: "empty-state",
          text: "Выберите эксперимент слева, чтобы посмотреть 6-раздельную карточку владельца.",
        })
      );
      return;
    }

    const card = exp.plain_card;
    const base = exp.baseline_eval;
    const cand = exp.candidate_eval || {};
    const ver = exp.verification || {};
    const ds = exp.dataset || {};
    const tr = exp.training || {};
    const dist = exp.distillation || {};

    const title = card ? card.title_ru : exp.name_ru;
    const badgeLabel = card ? card.verdict_badge_ru : VERDICT_RU[exp.verdict] || exp.verdict;
    const benefit = card ? card.user_benefit_ru : exp.user_value_ru;

    // Header
    const metaChips = [
      el("span", { className: "pill-tag", text: TRACK_LABELS[exp.track] || exp.track }),
      el("span", { className: "pill-tag mono", text: exp.experiment_id }),
      el("span", { className: "pill-tag", text: `Роль: ${exp.role}` }),
      el("span", { className: "pill-tag mono", text: exp.date_utc }),
      el("span", { className: "pill-tag", text: `Причина: ${exp.primary_cause}` }),
    ];
    if (exp.artifact_sha256) {
      metaChips.push(el("span", { className: "pill-tag mono", text: `SHA-256: ${exp.artifact_sha256.slice(0, 12)}` }));
    }

    host.appendChild(
      el(
        "div",
        { className: "detail-header" },
        el("div", null, el("div", { className: "meta-chips" }, metaChips), el("h2", { text: title })),
        el("span", { className: badgeClassForVerdict(exp.verdict), text: badgeLabel })
      )
    );

    // User benefit highlight
    host.appendChild(
      el(
        "div",
        { className: "benefit-callout" },
        el("div", { className: "benefit-callout-title", text: "Что это даёт пользователю Broxy" }),
        el("p", { text: benefit })
      )
    );

    // Before-vs-after metric comparison table
    const metricSpecs = [
      {
        label: "Утечки на canary (чем меньше, тем лучше)",
        before: base ? base.canary_recall_leaks : null,
        after: cand.canary_recall_leaks,
        fmt: (v) => fmtOptNum(v),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Пропуски full-span",
        before: base ? base.canary_fullspan_misses : null,
        after: cand.canary_fullspan_misses,
        fmt: (v) => fmtOptNum(v),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Каскадные утечки (цель: 0)",
        before: base ? base.canary_cascade_leaks : null,
        after: cand.canary_cascade_leaks,
        fmt: (v) => fmtOptNum(v),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Ложные срабатывания на чистых текстах",
        before: base ? base.canary_clean_fp : null,
        after: cand.canary_clean_fp,
        fmt: (v) => fmtOptNum(v),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Быстрый выход на чистых текстах (чем больше, тем лучше)",
        before: base ? base.canary_clean_fast_exit_rate : null,
        after: cand.canary_clean_fast_exit_rate,
        fmt: (v) => fmtOptPct(v),
        lowerIsBetter: false,
        isPct: true,
      },
      {
        label: "Пик памяти VmHWM (лимит 512 MiB)",
        before: base && base.vmhwm_mib > 0 ? base.vmhwm_mib : null,
        after: cand.vmhwm_mib > 0 ? cand.vmhwm_mib : null,
        fmt: (v) => fmtOptNum(v, " MiB", 1),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Размер модели ONNX",
        before: base && base.model_size_mib > 0 ? base.model_size_mib : null,
        after: cand.model_size_mib > 0 ? cand.model_size_mib : null,
        fmt: (v) => fmtOptNum(v, " MiB", 1),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Задержка p50 (медиана)",
        before: base ? base.latency_p50_ms : null,
        after: cand.latency_p50_ms,
        fmt: (v) => fmtOptNum(v, " мс", 1),
        lowerIsBetter: true,
        isPct: false,
      },
      {
        label: "Задержка p95 (хвост)",
        before: base ? base.latency_p95_ms : null,
        after: cand.latency_p95_ms,
        fmt: (v) => fmtOptNum(v, " мс", 1),
        lowerIsBetter: true,
        isPct: false,
      },
    ];

    const tbody = el(
      "tbody",
      null,
      metricSpecs.map((spec) =>
        el(
          "tr",
          null,
          el("td", { text: spec.label }),
          el("td", { className: "mono", text: spec.fmt(spec.before) }),
          el("td", { className: "mono", text: spec.fmt(spec.after) }),
          makeDeltaCell(spec.before, spec.after, spec.lowerIsBetter, spec.isPct)
        )
      )
    );

    host.appendChild(el("h3", { className: "subhead", text: "Сравнение метрик: до vs после" }));
    host.appendChild(
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { text: "Метрика" }),
              el("th", { text: "До (база)" }),
              el("th", { text: "После (кандидат)" }),
              el("th", { text: "Изменение" })
            )
          ),
          tbody
        )
      )
    );

    // 6-section plain-Russian card
    const sec1 = card ? card.section_1_model_role_ru : exp.user_value_ru;
    const sec2 = card ? card.section_2_before_state_ru : exp.before_summary_ru;
    const sec3 = card
      ? card.section_3_dataset_ru
      : `${ds.name || "н/д"} (${ds.row_count || 0} строк). ${ds.dedup_summary_ru || ""}`;
    const sec4 = card
      ? card.section_4_training_ru
      : `${tr.hardware_label || "н/д"}, ${Number(tr.cu_spent || 0).toFixed(2)} CU. ${tr.method_ru || ""}`;
    const sec5 = card
      ? card.section_5_distillation_ru
      : `${dist.why_ru || "Без дистилляции"} ($${Number(dist.cost_usd || 0).toFixed(4)})`;
    const sec6 = card ? card.section_6_result_explainer_ru : ver.summary_ru || exp.after_summary_ru;

    const sectionsGrid = el(
      "div",
      { className: "sections-grid" },
      el(
        "section",
        { className: "plain-section" },
        el("h3", { text: "1. Что за модель и зачем она Broxy" }),
        el("p", { text: sec1 })
      ),
      el(
        "section",
        { className: "plain-section" },
        el("h3", { text: "2. Какой была до тренировки" }),
        el("p", { text: sec2 })
      ),
      el(
        "section",
        { className: "plain-section" },
        el("h3", { text: "3. Где взяли и как проверили датасет" }),
        el("p", { text: sec3 }),
        el(
          "div",
          { className: "plain-section-meta" },
          el("span", {
            className: "pill-tag mono",
            text: Number(ds.row_count || 0) > 0 ? `Строк: ${ds.row_count}` : "Объём: н/д (в работе)",
          }),
          el("span", { className: "pill-tag mono", text: `Утечек с тестом: ${ds.leak_overlaps ?? 0}` }),
          el("span", { className: "pill-tag mono", text: `Реальных ПДн: ${ds.real_pii_count ?? 0}` })
        )
      ),
      el(
        "section",
        { className: "plain-section" },
        el("h3", { text: "4. Как тренировали" }),
        el("p", { text: sec4 }),
        el(
          "div",
          { className: "plain-section-meta" },
          el("span", { className: "pill-tag", text: BACKEND_LABELS[tr.backend] || tr.backend || "н/д" }),
          el("span", { className: "pill-tag mono", text: `${Number(tr.cu_spent || 0).toFixed(2)} CU` }),
          el("span", {
            className: "pill-tag mono",
            text: formatTrainingDurationPill(tr.duration_seconds),
          })
        )
      ),
      el(
        "section",
        { className: "plain-section" },
        el("h3", { text: "5. Дистилляция DeepSeek" }),
        el("p", { text: sec5 }),
        el(
          "div",
          { className: "plain-section-meta" },
          el("span", { className: "pill-tag", text: dist.used ? "Использовалась" : "Не использовалась" }),
          el("span", { className: "pill-tag mono", text: `$${Number(dist.cost_usd || 0).toFixed(4)}` }),
          el("span", {
            className: "pill-tag mono",
            text: `Сохр. цепочек: ${dist.reasoning_tokens_saved ?? 0}`,
          })
        )
      ),
      el(
        "section",
        { className: "plain-section" },
        el("h3", { text: "6. Объяснялка результата простыми словами" }),
        el("p", { text: sec6 })
      )
    );
    host.appendChild(sectionsGrid);

    // Lessons, Return Trigger, Next Step
    const lessons = card ? card.lessons_ru || [] : ver.lessons_ru || [];
    const returnTrigger = card ? card.return_trigger_ru : ver.return_trigger_ru || "н/д";
    const nextStep = card ? card.next_step_ru : ver.next_action_detail_ru || "н/д";

    const lessonsList = el(
      "ul",
      null,
      lessons.length
        ? lessons.map((line) => el("li", { text: line }))
        : [el("li", { text: "Без дополнительных выводов." })]
    );

    const footerGrid = el(
      "div",
      { className: "lessons-grid" },
      el("div", { className: "lesson-box" }, el("h3", { text: "Главные уроки" }), lessonsList),
      el(
        "div",
        { className: "lesson-box" },
        el("h3", { text: "Триггер возврата и следующий шаг" }),
        el("p", null, el("strong", { text: "Триггер возврата: " }), returnTrigger),
        el("p", null, el("strong", { text: "Следующий шаг: " }), nextStep),
        ver.next_action
          ? el("span", { className: "pill-tag mono", text: `Действие: ${ver.next_action}` })
          : null
      )
    );
    host.appendChild(footerGrid);
  }

  // -------------------------------------------------------------------------
  // Tab 3: Backlog
  // -------------------------------------------------------------------------
  function renderBacklogFilters() {
    const prioHost = document.getElementById("backlog-prio-filters");
    const trackHost = document.getElementById("backlog-track-filters");

    const prioOptions = [
      ["", "Все"],
      ["P0", "P0"],
      ["P1", "P1"],
      ["P2", "P2"],
      ["ARCHIVED", "Отброшенные с триггером возврата"],
    ];

    if (prioHost) {
      clearNode(prioHost);
      for (const [val, label] of prioOptions) {
        prioHost.appendChild(
          el("button", {
            type: "button",
            className: `filter-pill${state.backlogPrioFilter === val ? " is-selected" : ""}`,
            text: label,
            onClick: () => {
              state.backlogPrioFilter = val;
              renderBacklogFilters();
              renderBacklogGroups();
            },
          })
        );
      }
    }

    if (trackHost) {
      clearNode(trackHost);
      for (const [val, label] of Object.entries(TRACK_LABELS)) {
        trackHost.appendChild(
          el("button", {
            type: "button",
            className: `filter-pill${state.backlogTrackFilter === val ? " is-selected" : ""}`,
            text: label,
            onClick: () => {
              state.backlogTrackFilter = val;
              renderBacklogFilters();
              loadBacklog();
            },
          })
        );
      }
    }
  }

  async function loadBacklog() {
    const params = new URLSearchParams();
    if (state.backlogTrackFilter) params.set("track", state.backlogTrackFilter);
    const qs = params.toString();
    const data = await apiGet(`/api/backlog${qs ? "?" + qs : ""}`);
    state.backlogItems = data.items || [];
    renderBacklogGroups();
  }

  function renderBacklogGroups() {
    const host = document.getElementById("backlog-groups");
    if (!host) return;
    clearNode(host);

    const filtered = state.backlogItems.filter(
      (item) => !state.backlogPrioFilter || item.priority === state.backlogPrioFilter
    );

    if (!filtered.length) {
      host.appendChild(
        el("div", { className: "card" }, el("p", { className: "empty-state", text: "Нет задач по выбранным фильтрам." }))
      );
      return;
    }

    const order = ["P0", "P1", "P2", "ARCHIVED"];
    for (const prio of order) {
      const groupItems = filtered.filter((item) => item.priority === prio);
      if (!groupItems.length) continue;

      const cards = groupItems.map((item) => {
        const prereqs =
          item.prerequisites_ru && item.prerequisites_ru.length
            ? el("p", null, el("strong", { text: "Предпосылки: " }), item.prerequisites_ru.join("; "))
            : null;
        const dropReason = item.drop_reason_ru
          ? el("p", null, el("strong", { text: "Почему отброшено: " }), item.drop_reason_ru)
          : null;

        return el(
          "article",
          { className: "backlog-card" },
          el(
            "div",
            { className: "backlog-card-top" },
            el(
              "div",
              null,
              el("span", { className: prioClass(item.priority), text: item.priority }),
              " ",
              el("span", { className: "pill-tag", text: BACKEND_LABELS[item.recommended_backend] || item.recommended_backend })
            ),
            el("span", {
              className: item.status === "dropped" ? "badge badge-drop" : "badge badge-neutral",
              text: STATUS_LABELS[item.status] || item.status,
            })
          ),
          el("h3", { text: item.title_ru }),
          el("p", null, el("strong", { text: "Польза: " }), item.user_benefit_ru),
          el("p", null, el("strong", { text: "Гипотеза: " }), item.hypothesis_ru),
          prereqs,
          dropReason,
          el("p", null, el("strong", { text: "Триггер возврата: " }), item.return_trigger_ru),
          el(
            "div",
            { className: "backlog-card-footer" },
            el("span", { className: "pill-tag", text: TRACK_LABELS[item.track] || item.track }),
            el("span", { className: "pill-tag mono", text: `${Number(item.estimated_cu).toFixed(2)} CU` }),
            el("span", { className: "pill-tag mono", text: `$${Number(item.estimated_usd).toFixed(2)}` }),
            el("span", { className: "pill-tag mono", text: `~${item.estimated_minutes} мин` })
          )
        );
      });

      host.appendChild(
        el(
          "section",
          { className: "card" },
          el(
            "div",
            { className: "backlog-group-head" },
            el("h2", { text: PRIORITY_GROUP_TITLES[prio] || prio }),
            el("span", { className: "pill-tag mono", text: `${groupItems.length} шт.` })
          ),
          el("div", { className: "backlog-cards" }, cards)
        )
      );
    }
  }

  // -------------------------------------------------------------------------
  // Tab 4: Colab, Budget & Zero-Trace Security
  // -------------------------------------------------------------------------
  async function loadColabStatus() {
    state.colabStatus = await apiGet("/api/colab/status");
    renderColabTab();
  }

  function renderColabTab() {
    const data = state.colabStatus;
    if (!data) return;

    const alertSlot = document.getElementById("colab-alert-slot");
    if (alertSlot) {
      clearNode(alertSlot);
      if (data.unconfirmed_releases > 0) {
        alertSlot.appendChild(
          el("div", {
            className: "alert-danger",
            text: `Внимание: ${data.unconfirmed_releases} запуск(ов) в состоянии RELEASE_UNCONFIRMED. Новые запуски Colab заблокированы до проверки.`,
          })
        );
      }
    }

    const quotaHost = document.getElementById("colab-quota-card");
    if (quotaHost) {
      clearNode(quotaHost);
      const q = data.quota;
      if (!q) {
        quotaHost.appendChild(
          el("p", {
            className: "empty-state",
            text: "Снимок квоты Colab ещё не загружен. Нажмите «Обновить баланс Colab».",
          })
        );
      } else {
        const sessions =
          q.active_session_names && q.active_session_names.length
            ? q.active_session_names.join(", ")
            : "нет активных сессий";
        quotaHost.appendChild(
          el(
            "div",
            { className: "quota-grid" },
            el(
              "div",
              { className: "quota-stat" },
              el("div", { className: "quota-stat-label", text: "Текущий баланс" }),
              el("div", { className: "quota-stat-value mono", text: `${Number(q.balance_cu).toFixed(2)} CU` })
            ),
            el(
              "div",
              { className: "quota-stat" },
              el("div", { className: "quota-stat-label", text: "Текущий расход" }),
              el("div", { className: "quota-stat-value mono", text: `${Number(q.usage_rate_cu_hr).toFixed(2)} CU/ч` })
            ),
            el(
              "div",
              { className: "quota-stat" },
              el("div", { className: "quota-stat-label", text: "Активные VM" }),
              el("div", { className: "quota-stat-value mono", text: String(q.active_assignments) }),
              el("div", { className: "card-hint", text: sessions })
            ),
            el(
              "div",
              { className: "quota-stat" },
              el("div", { className: "quota-stat-label", text: "Снимок (UTC)" }),
              el("div", { className: "quota-stat-value mono", text: q.captured_at_utc.slice(0, 19).replace("T", " ") }),
              el("div", { className: "card-hint", text: `Источник: ${q.source}` })
            )
          )
        );
      }
    }

    renderCycleCalculator();
    renderColabRunsTable(data.runs || []);
    renderSecurityChecklist();
  }

  function renderCycleCalculator() {
    const out = document.getElementById("calc-output");
    if (!out) return;
    clearNode(out);

    const runs = Math.max(1, Number(document.getElementById("calc-runs")?.value || 1));
    const gpu = String(document.getElementById("calc-gpu")?.value || "colab_t4");
    const minutes = Math.max(1, Number(document.getElementById("calc-minutes")?.value || 45));
    const triplets = Math.max(0, Number(document.getElementById("calc-triplets")?.value || 2000));

    const colabData = state.colabStatus || {};
    const rates = colabData.cu_rates_per_hour || {
      vint_cpu: 0,
      colab_t4: 1.96,
      colab_l4: 4.82,
      colab_a100: 11.77,
    };
    const policy = colabData.nightly_policy || {
      min_reserve_cu: 25.0,
      max_cu_per_day: 8.0,
      max_usd_per_day: 0.5,
    };
    const balance = colabData.quota ? Number(colabData.quota.balance_cu) : null;
    const reserve = Number(policy.min_reserve_cu ?? 25.0);

    const cuPerHour = Number(rates[gpu] ?? 0);
    const totalCu = runs * (minutes / 60) * cuPerHour;
    const usdPer1k = 0.1037;
    const totalUsd = (triplets / 1000) * usdPer1k;
    const rawTriplets = triplets > 0 ? Math.ceil(triplets / 0.875) : 0;
    const callsB8 = rawTriplets > 0 ? Math.ceil(rawTriplets / 8) : 0;

    let reserveNote = "Баланс неизвестен";
    let reserveClass = "calc-metric-value mono";
    if (balance !== null) {
      const afterBal = balance - totalCu;
      const spendable = Math.max(0, balance - reserve);
      const cyclesFit = totalCu > 0 ? Math.floor(spendable / totalCu) : "∞";
      reserveNote =
        afterBal >= reserve
          ? `ОК: останется ${afterBal.toFixed(2)} CU (хватит на ${cyclesFit} цикл.)`
          : `РИСК: ниже резерва ${reserve.toFixed(0)} CU (${afterBal.toFixed(2)} CU)`;
      reserveClass = afterBal >= reserve ? "calc-metric-value mono delta-good" : "calc-metric-value mono delta-bad";
    }

    const dailyOk = totalCu <= Number(policy.max_cu_per_day ?? 8) && totalUsd <= Number(policy.max_usd_per_day ?? 0.5);

    out.appendChild(
      el(
        "div",
        null,
        el("div", { className: "calc-metric-label", text: "Расход Colab за цикл" }),
        el("div", { className: "calc-metric-value mono", text: `${totalCu.toFixed(2)} CU` })
      )
    );
    out.appendChild(
      el(
        "div",
        null,
        el("div", { className: "calc-metric-label", text: "Расход DeepSeek Zero-CoT" }),
        el("div", { className: "calc-metric-value mono", text: `$${totalUsd.toFixed(4)} (${callsB8} выз. B=8)` })
      )
    );
    out.appendChild(
      el(
        "div",
        null,
        el("div", { className: "calc-metric-label", text: "Проверка резерва 25 CU" }),
        el("div", { className: reserveClass, text: reserveNote })
      )
    );
    out.appendChild(
      el(
        "div",
        null,
        el("div", { className: "calc-metric-label", text: "Дневной лимит (Ступень 3)" }),
        el("div", {
          className: `calc-metric-value mono ${dailyOk ? "delta-good" : "delta-bad"}`,
          text: dailyOk
            ? `В пределах (${policy.max_cu_per_day} CU / $${Number(policy.max_usd_per_day).toFixed(2)})`
            : `Выше лимита (${policy.max_cu_per_day} CU / $${Number(policy.max_usd_per_day).toFixed(2)})`,
        })
      )
    );
  }

  function renderColabRunsTable(runs) {
    const host = document.getElementById("colab-runs-table");
    if (!host) return;
    clearNode(host);

    if (!runs.length) {
      host.appendChild(el("p", { className: "empty-state", text: "Запусков Colab в реестре пока нет." }));
      return;
    }

    const stateBadge = (st) => {
      if (st === "released" || st === "completed") return "badge badge-promote";
      if (st === "release_unconfirmed" || st === "failed") return "badge badge-drop";
      if (st === "running" || st === "allocating") return "badge badge-champion";
      return "badge badge-neutral";
    };

    const rows = runs.map((run) =>
      el(
        "tr",
        null,
        el("td", { className: "mono", text: `${run.run_id} (${run.session_name})` }),
        el("td", { text: BACKEND_LABELS[run.backend] || run.backend }),
        el("td", null, el("span", { className: stateBadge(run.state), text: run.state })),
        el("td", { className: "mono", text: fmtOptNum(run.elapsed_s !== null && run.elapsed_s !== undefined ? run.elapsed_s / 60 : null, " мин", 1) }),
        el("td", {
          className: "mono",
          text: `${Number(run.estimated_cu || 0).toFixed(2)} / ${fmtOptNum(run.actual_cu_spent, "", 2)}`,
        }),
        el("td", {
          className: "mono",
          text: `${fmtOptNum(run.before_cu, "", 2)} -> ${fmtOptNum(run.after_cu, "", 2)}`,
        }),
        el("td", { className: "mono", text: run.started_at_utc }),
        el("td", { text: run.error_summary || "н/д" })
      )
    );

    host.appendChild(
      el(
        "table",
        { className: "data-table" },
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { text: "Запуск / сессия" }),
            el("th", { text: "Железо" }),
            el("th", { text: "Состояние" }),
            el("th", { text: "Время" }),
            el("th", { text: "CU план / факт" }),
            el("th", { text: "Баланс до -> после" }),
            el("th", { text: "Старт (UTC)" }),
            el("th", { text: "Заметка" })
          )
        ),
        el("tbody", null, rows)
      )
    );
  }

  function renderSecurityChecklist() {
    const host = document.getElementById("security-checklist");
    if (!host) return;
    clearNode(host);

    const shield = (state.overview && state.overview.zero_trace_shield) || {};
    const policy = (state.colabStatus && state.colabStatus.nightly_policy) || {};

    const checks = [
      {
        ok: shield.bind_host === "127.0.0.1",
        title: "Только локальный интерфейс 127.0.0.1",
        desc: "Привязка к 0.0.0.0 и LAN запрещена; Host, Origin и CSRF X-Factory-Token проверяются сервером.",
      },
      {
        ok: Number(shield.real_pii_count || 0) === 0,
        title: `${shield.real_pii_count ?? 0} реальных ПДн`,
        desc: "Zero-Trace сканер проверяет каждый ответ HTTP до отправки и блокирует утечки кодом 500.",
      },
      {
        ok: Number(shield.reasoning_tokens_saved || 0) === 0,
        title: `${shield.reasoning_tokens_saved ?? 0} сохранённых цепочек рассуждений`,
        desc: "Дистилляция работает строго в режиме Zero-CoT без сохранения промежуточных рассуждений.",
      },
      {
        ok: Boolean(shield.blind_exam_locked) && Number(shield.blind_exam_touched_count || 0) === 0,
        title: ".broxy/ood-exam-v3/ заблокирован",
        desc: "Слепой экзамен и конфиги Broxy/Bitwarden/gcloud отрезаны на уровне файловой системы до open().",
      },
      {
        ok: Boolean(shield.csp_no_unsafe_inline),
        title: "Строгий CSP без 'unsafe-inline'",
        desc: "Все скрипты и стили локальные; X-Frame-Options: DENY и X-Content-Type-Options: nosniff включены.",
      },
      {
        ok: !policy.step3_enabled,
        title: policy.step3_enabled ? "Ночное расписание включено" : "Ночное расписание выключено",
        desc: "Текущий режим, ограничения и историю проверок показывает вкладка «Автопилот 24/7».",
      },
    ];

    for (const item of checks) {
      host.appendChild(
        el(
          "div",
          { className: `check-item ${item.ok ? "check-item-ok" : "check-item-warn"}` },
          el("div", { className: "check-title", text: `${item.ok ? "✓" : "!"} ${item.title}` }),
          el("div", { className: "check-desc", text: item.desc })
        )
      );
    }
  }

  // -------------------------------------------------------------------------
  // Tab 5: Closed-loop cycles
  // -------------------------------------------------------------------------
  const byId = document.getElementById.bind(document);

  const CYCLE_STAGES = {
    planned: "Запланирован", synthesizing: "Генерация примеров", bundle_ready: "Данные готовы",
    training: "Обучение", evaluating: "Проверка", recorded: "Результат записан",
    aborted: "Остановлен", failed: "Ошибка",
  };

  async function openCycleExperiment(id) {
    state.expTrackFilter = "";
    state.expVerdictFilter = "";
    state.selectedExperimentId = id;
    renderExperimentFilters();
    try {
      await loadExperiments();
      if (state.selectedExperimentId !== id) {
        showToast("Эксперимент ещё не появился в реестре. Обновите историю позже.", "warn");
        return;
      }
      setActiveTab("experiments");
      const detail = byId("exp-detail");
      detail.tabIndex = -1;
      detail.focus();
    } catch {
      showToast("Не удалось загрузить карточку эксперимента.", "err");
    }
  }

  function cycleCard(cycle) {
    const plan = cycle.plan || {};
    const stage = cycle.state || cycle.stage;
    const stageLabel = CYCLE_STAGES[stage] ? `${CYCLE_STAGES[stage]} / ${stage}` : stage;
    const stageTone = stage === "recorded" ? "promote"
      : stage === "failed" || stage === "aborted" ? "drop" : "champion";
    const slices = plan.target_slices || cycle.target_slices || [];
    const backend = plan.backend || cycle.backend;
    const accepted = cycle.synth_summary?.accepted_triplets ?? cycle.accepted_triplets;
    const expId = cycle.produced_experiment_id;
    const fact = (label, text) => el("div", null,
      el("dt", { text: label }), el("dd", { text }));
    const targets = slices.map((item) => item.slice_id || item).join(", ");
    return el("li", { className: "cycle-item" },
      el("article", { className: "card" },
        el("div", { className: "cycle-heading" },
          el("strong", { className: "mono", text: cycle.cycle_id }),
          el("span", { className: `badge badge-${stageTone}`, text: stageLabel || "Этап неизвестен" }),
          plan.dry_run && el("span", { className: "pill-tag", text: "Тест / Dry-Run" }),
          el("time", { text: cycle.updated_at_utc || cycle.started_at_utc || "" })),
        plan.title_ru && el("h3", { text: plan.title_ru }),
        el("dl", { className: "cycle-facts" },
          fact("Целевые срезы / Slices", targets || "Не указаны"),
          fact("Принято триплетов / Zero-CoT", `${fmtOptNum(accepted)} · ${fmtOptNum(cycle.actual_usd_spent, " $")}`),
          fact("Обучение / Backend", `${BACKEND_LABELS[backend] || backend || "н/д"} · ${fmtOptNum(cycle.actual_cu_spent, " CU")}`),
          fact("Следующая задача / Backlog", cycle.followup_backlog_id || "Пока нет")),
        cycle.error_summary && el("p", { className: "delta-bad", text: cycle.error_summary }),
        el("div", { className: "cycle-result" },
          el("span", { className: badgeClassForVerdict(cycle.verdict),
            text: VERDICT_RU[cycle.verdict] || cycle.verdict || "Пока без вердикта" }),
          expId && el("button", { type: "button", className: "btn btn-link",
            text: `Открыть эксперимент · ${expId}`, onClick: () => openCycleExperiment(expId) }))));
  }

  async function loadCycles() {
    const summary = byId("cycles-summary");
    const timeline = byId("cycles-timeline");
    const data = await apiGet("/api/cycles").catch(() => null);
    clearNode(summary);
    clearNode(timeline);
    if (!data) {
      timeline.appendChild(el("p", { className: "card empty-state", text: "Не удалось обновить историю циклов." }));
      return;
    }
    const { cycles, configured } = data;
    if (!cycles.length) {
      const message = configured
        ? "Циклов пока нет. После первого запуска здесь появятся этапы, расходы и результат проверки."
        : "История циклов пока не подключена. После подключения здесь появятся результаты запусков.";
      timeline.appendChild(el("p", { className: "card empty-state", text: message }));
      return;
    }
    const total = (field) => Number(cycles.reduce((sum, row) => sum + (row[field] ?? 0), 0).toFixed(6));
    const metrics = [
      ["Циклов в истории", cycles.length],
      ["С экспериментом", cycles.filter((row) => row.produced_experiment_id).length],
      ["Потрачено на обучение", `${total("actual_cu_spent")} CU`],
      ["Потрачено на примеры", `${total("actual_usd_spent")} $`],
    ];
    for (const [label, value] of metrics) {
      summary.appendChild(el("div", { className: "kpi-card" },
        el("div", { className: "kpi-label", text: label }),
        el("div", { className: "kpi-value mono", text: value })));
    }
    timeline.appendChild(el("ol", { className: "cycle-list" }, cycles.map(cycleCard)));
  }

  // Tab 6: Autopilot
  const PILOT_LABELS = {
    DISARMED: "ВЫКЛЮЧЕН / DISARMED",
    ARMED_DRY_RUN: "ТЕСТ / ARMED_DRY_RUN",
    ARMED_LIVE: "АКТИВЕН / ARMED_LIVE",
    PAUSED_BUDGET: "ЛИМИТ БЮДЖЕТА / PAUSED_BUDGET",
    TRIPPED_CIRCUIT_BREAKER: "ЗАЩИТА / TRIPPED_CIRCUIT_BREAKER",
    BLOCKED_UNCONFIRMED_RELEASE: "БЛОК VM / BLOCKED_UNCONFIRMED_RELEASE",
    BLOCKED_ACTIVE_VM: "ЗАНЯТА VM / BLOCKED_ACTIVE_VM",
    BLOCKED_LOW_RESERVE: "МАЛО CU / BLOCKED_LOW_RESERVE",
    PAUSED_COOLDOWN: "ПАУЗА / PAUSED_COOLDOWN",
    IDLE_NO_TASKS: "НЕТ ЗАДАЧ / IDLE_NO_TASKS",
    READY: "Готов к проверке / READY", RUNNING: "Идёт цикл / RUNNING",
  };

  function windowLabel(windowName) {
    return { day: "День / Day", night: "Ночь / Night" }[windowName] || "Текущий период";
  }

  function renderBudget(config, decision) {
    const meters = byId("autopilot-meters");
    clearNode(meters);
    const period = windowLabel(decision.active_window);
    for (const [label, key] of [[period + " · CU", "window_cu"], ["За 24 часа · CU", "daily_cu"],
      [period + " · $", "window_usd"], ["За 24 часа · $", "daily_usd"]]) {
      const used = decision[key + "_used"];
      const cap = decision[key + "_cap"];
      const known = Number.isFinite(used) && Number.isFinite(cap);
      const amount = known ? `${used} / ${cap}` : "Нет данных";
      const exhausted = known && used >= cap;
      meters.appendChild(el("label", { className: "budget-meter" },
        el("span", {}, label, el("strong", { className: "mono", text: amount })),
        known && el("progress", { className: exhausted ? "at-limit" : "",
          max: cap > 0 ? cap : 1, value: cap > 0 ? Math.min(used, cap) : 1,
          "aria-valuetext": amount })));
    }
    byId("autopilot-reserve").textContent =
      `Минимальный резерв · ${fmtOptNum(config.min_reserve_cu, " CU")}. Этот остаток нельзя тратить.`;
  }

  function renderTicks(ticks) {
    const tickTable = byId("autopilot-ticks");
    clearNode(tickTable);
    if (!ticks.length) {
      tickTable.appendChild(el("p", { className: "empty-state", text: "Проверок пока нет." }));
      return;
    }
    const headings = ["Время UTC", "Статус", "Период", "Задача", "Режим", "CU", "$", "Причина"];
    const rows = ticks.map((tick) => {
      const decision = tick.decision || tick;
      const dry = decision.effective_dry_run ?? tick.dry_run;
      const mode = dry === true ? "Тест / Dry-Run" : dry === false ? "Боевой / Live" : "н/д";
      const status = tick.status || decision.status;
      const cells = [tick.timestamp_utc, PILOT_LABELS[status] || status,
        windowLabel(tick.window || decision.active_window), decision.selected_backlog_id || "Нет",
        mode, fmtOptNum(tick.cu_spent), fmtOptNum(tick.usd_spent), tick.reason_ru || decision.reason_ru];
      return el("tr", null, cells.map((value) => el("td", { text: value ?? "н/д" })));
    });
    tickTable.appendChild(el("table", { className: "data-table" },
      el("thead", null, el("tr", null, headings.map((text) => el("th", { scope: "col", text })))),
      el("tbody", null, rows)));
  }

  function renderAutopilot(snapshot) {
    const { config = {}, decision = {}, recent_ticks = [] } = snapshot;
    const banner = byId("autopilot-status");
    const mode = config.mode || "DISARMED";
    const status = decision.status || mode;
    const primary = ["READY", "RUNNING"].includes(status) ? mode : status;
    const secondary = primary === mode ? PILOT_LABELS[status] : `Выбранный режим · ${mode}`;
    const tone = primary === "ARMED_LIVE" ? "promote" : primary === "ARMED_DRY_RUN" ? "champion"
      : primary === "DISARMED" ? "neutral" : primary.startsWith("PAUSED") ? "hold" : "drop";
    clearNode(banner);
    banner.appendChild(el("div", { className: "cycle-heading" },
      el("strong", { className: `badge badge-${tone}`, text: PILOT_LABELS[primary] || primary }),
      status !== mode && el("span", { text: secondary })));
    banner.appendChild(el("p", { text: decision.reason_ru || "Причина не указана." }));
    renderBudget(config, decision);
    renderTicks(recent_ticks);
  }

  let liveExecutorConfigured = true;

  function updateLiveButton() {
    const controls = byId("autopilot-controls");
    byId("btn-arm-live").disabled =
      controls.disabled || !liveExecutorConfigured || !byId("owner-approval").checked;
  }

  let pilotRequest = 0;
  let actionPending = false;

  async function loadAutopilot() {
    if (actionPending) return;
    const request = ++pilotRequest;
    const controls = byId("autopilot-controls");
    const notice = byId("autopilot-notice");
    controls.disabled = true;
    byId("owner-approval").checked = false;
    updateLiveButton();
    try {
      const { configured, autopilot } = await apiGet("/api/autopilot");
      if (request !== pilotRequest) return;
      liveExecutorConfigured = autopilot?.live_executor_configured !== false;
      renderAutopilot(autopilot);
      controls.disabled = !configured || controls.dataset.actions !== "available" || !getCsrfToken();
      updateLiveButton();
      notice.textContent = controls.disabled
        ? "Только просмотр. Управление автопилотом не подключено."
        : liveExecutorConfigured
        ? "Тестовый тик проверяет одну задачу без платного обучения. Тест 24/7 повторяет проверку по расписанию."
        : "Боевой 24/7 (Live) заблокирован до настройки рецепта live_recipe.json (доступны тестовый тик и Dry-Run).";
    } catch {
      if (request !== pilotRequest) return;
      notice.textContent = "Состояние не обновлено. Управление временно недоступно.";
      byId("autopilot-status").textContent = "Не удалось получить состояние автопилота.";
      clearNode(byId("autopilot-meters"));
      clearNode(byId("autopilot-reserve"));
      clearNode(byId("autopilot-ticks"));
    }
  }

  async function sendAutopilotAction(action) {
    const controls = byId("autopilot-controls");
    if (controls.disabled) return;
    const payload = { action };
    if (action === "arm_live") {
      if (!byId("owner-approval").checked) return;
      payload.owner_approved_steps_1_2 = true;
    }
    controls.disabled = true;
    actionPending = true;
    updateLiveButton();
    const refresh = byId("btn-refresh-autopilot");
    refresh.disabled = true;
    try {
      await apiPost("/api/autopilot/action", payload);
      showToast("Команда автопилота принята.", "ok");
    } catch (err) {
      if (err.status === 429) {
        showToast(`Повторите команду через ${err.payload.retry_after_s} с.`, "warn");
      } else {
        showToast(err.payload?.message || "Команда не подтверждена. Проверьте состояние автопилота.", "err");
      }
    } finally {
      actionPending = false;
      await loadAutopilot();
      refresh.disabled = false;
    }
  }

  // Dashboard actions
  async function handleRefreshColab() {
    const btn = document.getElementById("btn-refresh-colab");
    if (btn) btn.disabled = true;
    try {
      const resp = await apiPost("/api/colab/refresh");
      showToast(
        `Баланс Colab обновлён: ${Number(resp.quota.balance_cu).toFixed(2)} CU (активных VM: ${resp.quota.active_assignments}).`,
        "ok"
      );
      await Promise.all([refreshOverview(), loadColabStatus()]);
    } catch (err) {
      if (err.status === 429) {
        const waitS = err.payload && err.payload.retry_after_s ? err.payload.retry_after_s : "несколько";
        showToast(`Слишком частый запрос к Colab. Повторите через ${waitS} сек.`, "warn");
      } else if (err.status === 503) {
        showToast("Живой обработчик обновления Colab не подключён в этой сессии.", "warn");
      } else {
        showToast(`Не удалось обновить баланс Colab (${err.message}).`, "err");
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleSyncSources() {
    const btn = document.getElementById("btn-sync");
    if (btn) btn.disabled = true;
    try {
      await apiPost("/api/sync");
      showToast("Внешние отчёты синхронизированы.", "ok");
      await refreshAll();
    } catch (err) {
      if (err.status === 503) {
        showToast("Обработчик синхронизации внешних отчётов не подключён.", "warn");
      } else {
        showToast(`Ошибка синхронизации (${err.message}).`, "err");
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function handleExportSnapshot() {
    const btn = document.getElementById("btn-export-snapshot");
    if (btn) btn.disabled = true;
    try {
      const resp = await fetch("/api/export/static-snapshot", {
        method: "GET",
        credentials: "same-origin",
      });
      if (!resp.ok) {
        throw new Error(`http_${resp.status}`);
      }
      const htmlText = await resp.text();
      const blob = new Blob([htmlText], { type: "text/html;charset=utf-8" });
      const blobUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = blobUrl;
      link.download = "broxy-model-factory-snapshot.html";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(blobUrl);
      showToast("Автономный HTML-снимок сформирован и скачан.", "ok");
    } catch (err) {
      showToast(`Не удалось выгрузить HTML-снимок (${err.message}).`, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function refreshOverview() {
    state.overview = await apiGet("/api/overview");
    renderOverview();
    renderSecurityChecklist();
  }

  async function refreshAll() {
    try {
      await Promise.all([refreshOverview(), loadExperiments(), loadBacklog(), loadColabStatus(),
        loadCycles(), loadAutopilot()]);
    } catch (err) {
      showToast(`Ошибка загрузки данных дашборда (${err.message}).`, "err");
    }
  }

  function wireEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        setActiveTab(btn.dataset.tab || "overview");
        if (state.activeTab === "cycles") loadCycles();
        if (state.activeTab === "autopilot") loadAutopilot();
      });
    });

    byId("btn-refresh-cycles").addEventListener("click", loadCycles);
    byId("btn-refresh-autopilot").addEventListener("click", loadAutopilot);
    byId("owner-approval").addEventListener("change", updateLiveButton);
    document.querySelectorAll("#autopilot-controls [data-action]").forEach((btn) => {
      btn.addEventListener("click", () => sendAutopilotAction(btn.dataset.action));
    });

    const btnRefresh = document.getElementById("btn-refresh-colab");
    if (btnRefresh) btnRefresh.addEventListener("click", handleRefreshColab);

    const btnSync = document.getElementById("btn-sync");
    if (btnSync) btnSync.addEventListener("click", handleSyncSources);

    const btnExport = document.getElementById("btn-export-snapshot");
    if (btnExport) btnExport.addEventListener("click", handleExportSnapshot);

    const calcForm = document.getElementById("cycle-calc-form");
    if (calcForm) {
      calcForm.addEventListener("input", renderCycleCalculator);
      calcForm.addEventListener("change", renderCycleCalculator);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    wireEvents();
    renderExperimentFilters();
    renderBacklogFilters();
    refreshAll();
  });
})();
