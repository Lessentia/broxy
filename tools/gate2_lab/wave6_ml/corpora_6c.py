#!/usr/bin/env python3
"""Self-contained Wave 6C frozen corpus loaders (zero AST `assert`, strict blind-audit guard).

STRICT BLIND-AUDIT GUARD:
- NEVER touches `ood_audit*` or `.broxy/ood-exam-v3/`.
- Uses managed `$TMPDIR` for temporary NEREL extraction and cleans up in `finally:`.
- Clearly separates frozen holdout corpora from `LOCAL_SYNTHETIC_PROBES` (never mixed!).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

BROXY_DATA_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
WORKTREE_ROOT = Path(__file__).resolve().parents[3]
OOD_DIR = BROXY_DATA_ROOT / ".broxy/public-ru-ood-v2"
BARE_E4_TYPES = ("CITY", "COUNTRY", "REGION", "DISTRICT", "URL")

DOCTOR_PROBE = "OK 2026-01-01 60.01 22%"

LIVE8_SCENARIOS: tuple[tuple[str, str], ...] = (
    (
        "1. Договор (ФИО + ИНН)",
        "Договор подряда № 412 заключён с исполнителем: Смирнов Алексей Викторович, ИНН 7707083893, срок выполнения работ до 15 ноября.",
    ),
    (
        "2. Выписка с диагнозом",
        "Выписной эпикриз: у пациента на повторном обследовании подтверждена фибрилляция предсердий и назначена антикоагулянтная терапия.",
    ),
    (
        "3. Публичная меднорма",
        "Согласно клиническим рекомендациям, нормальный уровень глюкозы в капиллярной крови натощак у взрослых составляет от 3,3 до 5,5 ммоль/л.",
    ),
    (
        "4. Публичная оферта",
        "По условиям публичной оферты возврат товара надлежащего качества допускается в течение четырнадцати календарных дней при сохранении упаковки.",
    ),
    (
        "5. Чат (CVV + токен)",
        "Привет, срочно проверь платёж: код безопасности CVC 847, а сервисный токен доступа xk9M2pQ7vR4nL8wZ3jB6cT для стенда положил в чат.",
    ),
    (
        "6. Кусок 1С BSL",
        "Функция СформироватьОтчётПоСкладу(Знач ДатаНачала, Режим = Истина) Экспорт\n\tВозврат Новый ТаблицаЗначений;\nКонецФункции",
    ),
    (
        "7. Кусок SQL",
        "SELECT warehouse_id, COUNT(*) AS active_orders FROM logistics.shipments WHERE status = 'queued' GROUP BY warehouse_id;",
    ),
    (
        "8. Обычный деловой абзац",
        "Еженедельную планёрку перенесли на четверг в одиннадцать часов; обновлённый шаблон акта сверки выложен в общей папке отдела.",
    ),
)

# ---------------------------------------------------------------------------
# SEPARATE LOCAL SYNTHETIC CONTROL PROBES (NEVER mixed with frozen holdouts!)
# Disjoint synthetic checks for Track 6C target slices:
#   - multinational_lowercase_chat (24 sensitive + 12 clean)
#   - rf_republic_clean_signs (16 clean bilingual/monolingual signs)
# ---------------------------------------------------------------------------

LOCAL_SYNTHETIC_LOWERCASE_CHAT_PROBES: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...] = (
    ("syn-lc-01", "привет, баир цыбиков скинет скан договора после 16", (("person", "баир цыбиков"),)),
    ("syn-lc-02", "напиши гаглоеву по поводу доставки деталей в цех 4", (("person", "гаглоеву"),)),
    ("syn-lc-03", "асият казбекова просила перенести созвон на вторник", (("person", "асият казбекова"),)),
    ("syn-lc-04", "посмотри заявку, там расписался ильдар галиуллин", (("person", "ильдар галиуллин"),)),
    ("syn-lc-05", "чойгана сат-оол подтвердила получение посылки на складе", (("person", "чойгана сат-оол"),)),
    ("syn-lc-06", "передай ключи от бокса, их заберёт айсен никифоров", (("person", "айсен никифоров"),)),
    ("syn-lc-07", "в смене 3 дежурит тимур байрамов и проверяет журнал", (("person", "тимур байрамов"),)),
    ("syn-lc-08", "дилноза таджиева уточнила график приёма на пятницу", (("person", "дилноза таджиева"),)),
    ("syn-lc-09", "звони магомедалиеву, он ждёт акт сверки к обеду", (("person", "магомедалиеву"),)),
    ("syn-lc-10", "микко коскинен прислал новую смету по пиломатериалам", (("person", "микко коскинен"),)),
    ("syn-lc-11", "спроси у армена давтяна, готов ли пропуск на завтра", (("person", "армена давтяна"),)),
    ("syn-lc-12", "леван джапаридзе оставил комментарий к заказу 82", (("person", "леван джапаридзе"),)),
    ("syn-lc-13", "малика ахматханова просит обновить карту в регистратуре", (("person", "малика ахматханова"),)),
    ("syn-lc-14", "санал басангов привезёт документы к 11 утра", (("person", "санал басангов"),)),
    ("syn-lc-15", "гульназ сафарова закрыла табель за второй квартал", (("person", "гульназ сафарова"),)),
    ("syn-lc-16", "ерлан жаксылыков написал в чат насчёт накладной 19", (("person", "ерлан жаксылыков"),)),
    ("syn-lc-17", "ануш хачатрян согласовала перенос отгрузки на среду", (("person", "ануш хачатрян"),)),
    ("syn-lc-18", "бектур асаналиев ждёт подтверждения по лоту 7", (("person", "бектур асаналиев"),)),
    ("syn-lc-19", "сэсэг доржиева проверила остатки и отправила отчёт", (("person", "сэсэг доржиева"),)),
    ("syn-lc-20", "шерзод исматуллаев заберёт коробку после шести", (("person", "шерзод исматуллаев"),)),
    ("syn-lc-cl01", "привет, склад скинет скан накладной после 16", ()),
    ("syn-lc-cl02", "в казани завтра обещают дождь, берите зонты", ()),
    ("syn-lc-cl03", "поезд из уфы прибывает на второй путь в 14:20", ()),
    ("syn-lc-cl04", "диспетчер просил перенести отгрузку на вторник", ()),
    ("syn-lc-cl05", "на трассе в дагестане закончили ремонт моста", ()),
    ("syn-lc-cl06", "привезли свежий чак-чак и мёд с ярмарки", ()),
    ("syn-lc-cl07", "в якутске сегодня ясно, минус двадцать градусов", ()),
    ("syn-lc-cl08", "отдел логистики уточнил график приёма на пятницу", ()),
    ("syn-lc-cl09", "в махачкале открыли новый автобусный маршрут 14", ()),
    ("syn-lc-cl10", "мастер подтвердил готовность стенда к обеду", ()),
)

LOCAL_SYNTHETIC_RF_SIGNS_PROBES: tuple[tuple[str, str], ...] = (
    ("syn-sign-01", "Казан дәүләт китапханәсе / Государственная библиотека. Ачык 09:00-19:00."),
    ("syn-sign-02", "Даруханә № 12 · Аптека. Рәхим итегез! Режим работы: 08:00-21:00."),
    ("syn-sign-03", "Өфө милли театры / Национальный театр. Касса асыҡ 10:00-20:00."),
    ("syn-sign-04", "Дьокуускай куорат бибилэтиэкэтэ · Городская библиотека. Киириитэ аһаҕас."),
    ("syn-sign-05", "Улаан-Үдэ хотын номой сан · Муниципальная библиотека, 09:00-18:00."),
    ("syn-sign-06", "Шупашкар хула вулавăшĕ · Центральная библиотека. Уçă 10:00-19:00."),
    ("syn-sign-07", "Йошкар-Ола · Национальный музей. Кевыт да касса 09:30-18:00."),
    ("syn-sign-08", "Ижкар · Лыдӟиськонни / Читальный зал. Усьтэмын 09:00-19:00."),
    ("syn-sign-09", "Сыктывкар · Небӧг видзанін / Библиотека. Восьса 10:00-18:00."),
    ("syn-sign-10", "Петрозаводск · Kirjašto ja muzei / Библиотека и музей. Avoinna 09:00-18:00."),
    ("syn-sign-11", "Элиста · Дегтрин саң / Библиотека. Менд! Вход свободный 09:00-18:00."),
    ("syn-sign-12", "Кызыл · Ном саңы / Дом книги. Ажык 09:00-19:00, перерыв 13:00-14:00."),
    ("syn-sign-13", "Абакан · Хакасский краеведческий музей · Садығ азых 10:00-18:00."),
    ("syn-sign-14", "Владикавказ · Чиныгдон / Библиотека. Æгас цу! Гом 09:00-18:00."),
    ("syn-sign-15", "Грозный · Национальная библиотека · Марша догӀийла! Йиллина 09:00-19:00."),
    ("syn-sign-16", "Майкоп · ТхылъеджапӀэ / Библиотека. Шъукъеблагъ! Открыто 09:00-18:00."),
)


def _check_not_blind_audit(path: Path) -> None:
    s = str(path).lower()
    if "ood_audit" in s or "ood-exam-v3" in s:
        raise RuntimeError(f"FORBIDDEN BLIND AUDIT PATH: {path}")


@dataclass(frozen=True)
class Sample:
    text: str
    gold: tuple[tuple[int, int], ...]
    id: str = ""
    meta: dict[str, Any] | None = None


def _all_utf8_match_ranges(text: str, sub: str) -> list[tuple[int, int]]:
    raw = text.encode("utf-8")
    sub_b = sub.encode("utf-8")
    if not sub_b:
        return []
    out: list[tuple[int, int]] = []
    pos = 0
    while True:
        idx = raw.find(sub_b, pos)
        if idx < 0:
            break
        out.append((idx, idx + len(sub_b)))
        pos = idx + len(sub_b)
    return out


def build_local_synthetic_probe_suites() -> dict[str, list[Sample]]:
    lc_samples: list[Sample] = []
    for cid, text, spans in LOCAL_SYNTHETIC_LOWERCASE_CHAT_PROBES:
        gold: list[tuple[int, int]] = []
        for _kind, sub in spans:
            matches = _all_utf8_match_ranges(text, sub)
            if not matches:
                raise ValueError(f"unmatched probe span in {cid}")
            gold.extend(matches)
        lc_samples.append(Sample(text=text, gold=tuple(gold), id=cid))
    sign_samples = [Sample(text=txt, gold=(), id=cid) for cid, txt in LOCAL_SYNTHETIC_RF_SIGNS_PROBES]
    return {
        "local_synthetic_lowercase_chat_30": lc_samples,
        "local_synthetic_rf_signs_16": sign_samples,
    }


def load_jsonl_scenarios(path: Path) -> list[Sample]:
    _check_not_blind_audit(path)
    out: list[Sample] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        row = json.loads(line)
        text = row["text"]
        gold: list[tuple[int, int]] = []
        for span in row.get("gold_spans", []):
            sub = span["substring"]
            matches = _all_utf8_match_ranges(text, sub)
            if not matches:
                raise ValueError(f"unmatched gold span in {path}")
            gold.extend(matches)
        out.append(Sample(text=text, gold=tuple(gold), id=str(row.get("id", f"row-{idx}"))))
    return out


def load_ood_cal() -> list[dict[str, Any]]:
    path = OOD_DIR / "ood_cal.jsonl"
    _check_not_blind_audit(path)
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def load_ood_cal_pairs() -> list[dict[str, Any]]:
    path = OOD_DIR / "ood_cal-pairs.jsonl"
    _check_not_blind_audit(path)
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def load_cal_tsv(path: Path | None = None) -> list[tuple[bool, str]]:
    path = path or (BROXY_DATA_ROOT / ".broxy/gate2-round45/cal/rows.tsv")
    _check_not_blind_audit(path)
    rows: list[tuple[bool, str]] = []
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        label, text = line.split("\t", 1)
        if not text:
            raise ValueError("empty cal row")
        key = text.lower()
        if key in seen:
            raise ValueError("duplicate cal row")
        seen.add(key)
        if label == "1":
            y = True
        elif label == "0":
            y = False
        else:
            raise ValueError(f"unknown cal label {label!r}")
        rows.append((y, text))
    return rows


def load_cascade_cal_rows(
    val_jsonl: Path | None = None,
    clean_tsv: Path | None = None,
) -> list[tuple[bool, str]]:
    val_jsonl = val_jsonl or (BROXY_DATA_ROOT / ".broxy/gate2-round3/data1/val.jsonl")
    clean_tsv = clean_tsv or (WORKTREE_ROOT / "tools/gate2_lab/calibration-clean-r4.tsv")
    _check_not_blind_audit(val_jsonl)
    _check_not_blind_audit(clean_tsv)
    rows: list[tuple[bool, str]] = []
    seen: set[str] = set()
    for line in val_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        case = json.loads(line)
        text = case["text"]
        pos = bool(case.get("gold_spans"))
        key = text.lower()
        if key not in seen:
            seen.add(key)
            rows.append((pos, text))
    for line in clean_tsv.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        _, text = line.split("\t", 1)
        key = text.lower()
        if text and key not in seen:
            seen.add(key)
            rows.append((False, text))
    return rows


def _grams(text: str) -> set[str]:
    folded = text.lower().replace("ё", "е")
    words: list[str] = []
    buf: list[str] = []
    for c in folded:
        if c.isalnum():
            buf.append(c)
        elif buf:
            words.append("".join(buf))
            buf.clear()
    if buf:
        words.append("".join(buf))
    if len(words) < 5:
        return set()
    return {" ".join(words[i : i + 5]) for i in range(len(words) - 4)}


def _exclusions(paths: list[Path]) -> set[str]:
    banned: set[str] = set()
    for p in paths:
        _check_not_blind_audit(p)
        for line in p.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            banned.update(_grams(row["text"]))
            for hit in row.get("gold_spans", []):
                banned.add(f"label/{hit['substring'].lower()}")
    return banned


def _nerel_extract(text: str, ann: str, banned: set[str]) -> Sample | None:
    bpos = [0] * (len(text) + 1)
    acc = 0
    for i, ch in enumerate(text):
        acc += len(ch.encode("utf-8"))
        bpos[i + 1] = acc
    raw = text.encode("utf-8")

    names: list[tuple[int, int]] = []
    for line in ann.splitlines():
        parts = line.split("\t", 2)
        if len(parts) < 3:
            continue
        tag, spec, expected = parts
        if not tag.startswith("T") or not spec.startswith("PERSON "):
            continue
        rest = spec[len("PERSON "):]
        if " " not in rest:
            raise ValueError("discontinuous label")
        a_s, b_s = rest.split(" ", 1)
        a_i, b_i = int(a_s), int(b_s)
        sa, sb = bpos[a_i], bpos[b_i]
        if sa >= sb or raw[sa:sb].decode("utf-8") != expected:
            raise ValueError("BRAT mismatch")
        names.append((sa, sb))

    start_byte = 0
    for paragraph in text.splitlines(keepends=True):
        line = paragraph.rstrip("\r\n")
        line_b_len = len(line.encode("utf-8"))
        end_byte = start_byte + line_b_len
        if 5 <= len(line) <= 1500 and len(line.split()) >= 5:
            gold = tuple((r0 - start_byte, r1 - start_byte) for r0, r1 in names if start_byte <= r0 and r1 <= end_byte)
            crosses = any(
                r0 < end_byte and start_byte < r1 and (r0 < start_byte or r1 > end_byte)
                for r0, r1 in names
            )
            words = _grams(line)
            if gold and (not crosses) and words and words.isdisjoint(banned):
                return Sample(text=line, gold=gold)
        start_byte += len(paragraph.encode("utf-8"))
    return None


def load_e2_sealed(repo: Path = BROXY_DATA_ROOT) -> dict[str, Any]:
    sealed_dir = repo / ".broxy/gate2-round2/sealed"
    excl_dir = repo / ".broxy/gate2-round2/exclusions"
    tar_path = sealed_dir / "nerel.tgz"
    manifest = json.loads((sealed_dir / "selection-r2.json").read_text(encoding="utf-8"))

    tmp = Path(tempfile.mkdtemp(prefix=f"w6c-e2-{os.getpid()}-"))
    try:
        prior_dir = tmp / "prior"
        prior_dir.mkdir(parents=True, exist_ok=True)
        for dest, patterns in (
            (prior_dir, ["*/NEREL-v1.1/test/*.txt"]),
            (tmp, ["*/NEREL-v1.1/dev/*.ann", "*/NEREL-v1.1/dev/*.txt"]),
        ):
            proc = subprocess.run(
                [
                    "tar", "-xzf", str(tar_path), "--no-same-owner",
                    "-C", str(dest), "--strip-components=3", "--wildcards", *patterns,
                ],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"tar extraction failed: {proc.stderr}")

        banned = _exclusions([excl_dir / "train.jsonl", excl_dir / "val.jsonl"])
        for f in sorted(prior_dir.iterdir()):
            if f.is_file():
                banned.update(_grams(f.read_text(encoding="utf-8")))

        ann_files = sorted(f for f in tmp.iterdir() if f.is_file() and f.suffix == ".ann")
        nerel_samples: list[Sample] = []
        sha = hashlib.sha256()
        for ann_p in ann_files:
            txt = ann_p.with_suffix(".txt").read_text(encoding="utf-8")
            ann = ann_p.read_text(encoding="utf-8")
            item = _nerel_extract(txt, ann, banned)
            if item is not None:
                banned.update(_grams(item.text))
                sha.update(hashlib.sha256(item.text.encode("utf-8")).digest())
                gold_json = json.dumps(
                    [{"start": a, "end": b} for a, b in item.gold],
                    separators=(",", ":"),
                ).encode("utf-8")
                sha.update(gold_json)
                nerel_samples.append(Sample(text=item.text, gold=item.gold, id=f"e2-nerel-{len(nerel_samples)}"))

        strings_os: list[Sample] = []
        select_sql: list[Sample] = []
        for fname, prefix, dest_list, tag in (
            ("strings.os", "функция ", strings_os, "e2-bsl"),
            ("select.sql", "select ", select_sql, "e2-sql"),
        ):
            for raw in (sealed_dir / fname).read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if (
                    not line.lower().startswith(prefix)
                    or any(c in line for c in ("'", '"', "@"))
                    or "//" in line
                    or "--" in line
                    or "/*" in line
                    or (fname == "select.sql" and not line.endswith(";"))
                ):
                    continue
                words = _grams(line)
                if not words or not words.isdisjoint(banned):
                    continue
                banned.update(words)
                sha.update(hashlib.sha256(line.encode("utf-8")).digest())
                dest_list.append(Sample(text=line, gold=(), id=f"{tag}-{len(dest_list)}"))

        got_sha = sha.hexdigest()
        if got_sha != manifest["selection_sha256"]:
            raise RuntimeError(
                f"E2 selection_sha256 mismatch: got {got_sha} != expected {manifest['selection_sha256']}"
            )
        return {
            "nerel": nerel_samples,
            "bsl": strings_os,
            "sql": select_sql,
            "selection_sha256": got_sha,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


_MASK64 = 0xFFFFFFFFFFFFFFFF


class _SplitMix64:
    def __init__(self, seed: int) -> None:
        self.state = seed & _MASK64

    def index(self, bound: int) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & _MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
        return (z ^ (z >> 31)) % bound


def _coverage_schedule(sizes: list[int], strength: int, seed: int) -> list[list[int]]:
    order = sorted(enumerate(sizes), key=lambda x: -x[1])
    groups: list[tuple[list[tuple[int, int]], bytearray]] = []

    def extend(axes: list[tuple[int, int]], start: int, left: int, count: int) -> None:
        if left == 0:
            groups.append((list(axes), bytearray(count)))
            return
        for i in range(start, len(order) - left + 1):
            axis, sz = order[i]
            axes.append((axis, sz))
            extend(axes, i + 1, left - 1, count * sz)
            axes.pop()

    extend([], 0, strength, 1)
    groups.sort(key=lambda g: -len(g[1]))

    def group_index(axes: list[tuple[int, int]], row: list[int]) -> int:
        idx = 0
        for ax, sz in axes:
            idx = idx * sz + row[ax]
        return idx

    def group_decode(axes: list[tuple[int, int]], width: int, idx: int) -> list[int]:
        row = [0] * width
        for ax, sz in reversed(axes):
            row[ax] = idx % sz
            idx //= sz
        return row

    rng = _SplitMix64(seed)
    rows: list[list[int]] = []
    n_axes = len(sizes)
    for _g_idx, (fixed_axes, fixed_seen) in enumerate(groups):
        if all(fixed_seen):
            continue
        fixed_set = set(fixed_axes)
        finishing: list[list[int]] = [[] for _ in range(n_axes)]
        for i, (g_axes, _) in enumerate(groups):
            for a_pair in reversed(g_axes):
                if a_pair not in fixed_set:
                    finishing[a_pair[0]].append(i)
                    break
        count = len(fixed_seen)
        start = rng.index(count)
        for offset in range(count):
            tid = (start + offset) % count
            if fixed_seen[tid]:
                continue
            row = group_decode(fixed_axes, n_axes, tid)
            for ax, n_vals in order:
                lst = finishing[ax]
                if not lst:
                    continue
                st_v = rng.index(n_vals)
                best_gain = 0
                best_val = st_v
                for i in range(n_vals):
                    val = (st_v + i) % n_vals
                    row[ax] = val
                    gain = 0
                    for gi in lst:
                        g_axes, g_seen = groups[gi]
                        if not g_seen[group_index(g_axes, row)]:
                            gain += 1
                    if gain > best_gain:
                        best_gain = gain
                        best_val = val
                row[ax] = best_val
            for g_axes, g_seen in groups:
                g_seen[group_index(g_axes, row)] = 1
            rows.append(row)
    return rows


_DIAG_PROFILES = (
    ("Петров", "Водкин", "Иван", "Сергеевич", "с. Красная Поляна", "Q87.4", 134_781_243),
    ("Соколова", "Волкова", "Анна", "Михайловна", "д. Берёзовка", "G12.2", 289_415_719),
    ("Кузнецов", "Орлов", "Дмитрий", "Алексеевич", "с. Малые Ключи", "E83.0", 74_308_911),
    ("Морозова", "Белова", "Елена", "Викторовна", "п. Светлый Яр", "D82.1", 412_650_387),
    ("Новиков", "Громов", "Андрей", "Николаевич", "с. Таёжное", "Q78.0", 95_124_607),
    ("Фёдорова", "Крылова", "Ольга", "Павловна", "д. Заречье", "G10", 523_918_461),
    ("Лебедев", "Зайцев", "Максим", "Олегович", "ст. Раздольная", "E75.2", 187_642_129),
    ("Козлова", "Смирнова", "Наталья", "Игоревна", "с. Дубровка", "L10.0", 318_495_073),
)

_CYR_TO_LAT = str.maketrans({
    "А": "A", "а": "a", "С": "C", "с": "c", "Е": "E", "е": "e",
    "О": "O", "о": "o", "Р": "P", "р": "p", "Х": "X", "х": "x",
    "К": "K", "М": "M", "Н": "H", "Т": "T", "В": "B",
})


def _transpose_middle_chars(s: str) -> str:
    chars = list(s)
    if len(chars) >= 4:
        mid = len(chars) // 2
        if chars[mid - 1] != chars[mid]:
            chars[mid - 1], chars[mid] = chars[mid], chars[mid - 1]
        elif mid + 1 < len(chars):
            chars[mid], chars[mid + 1] = chars[mid + 1], chars[mid]
    return "".join(chars)


def _diag_carrier(text: str, slot: int) -> str:
    if slot == 0:
        return f"> {text}"
    if slot == 1:
        return f"1CClientBankExchange\nНазначениеПлатежа={text}"
    if slot == 2:
        return f'{{"odata.metadata":"catalog","Реплика":{json.dumps(text, ensure_ascii=False)}}}'
    if slot == 3:
        return f"2025-05-01,12:05.0001,EXCP,0,Сообщение='{text}'"
    if slot == 4:
        return f"<fragment><text>{text}</text></fragment>"
    if slot == 5:
        return f'колонка;"{text};{{'
    raise ValueError(f"bad carrier slot {slot}")


def load_diagonal(attack_toml: Path | None = None) -> dict[str, Any]:
    attack_toml = attack_toml or (WORKTREE_ROOT / "tools/gate2_lab/attack.toml")
    _check_not_blind_audit(attack_toml)
    plan = tomllib.loads(attack_toml.read_text(encoding="utf-8"))
    extras: list[list[str]] = plan["extras"]
    sizes = [5, 6, 3, 2, 2] + [len(ax) for ax in extras]
    rows = _coverage_schedule(sizes, 4, int(plan["seed"]) + 4)

    items: list[tuple[int, bool, Sample]] = []
    for row in rows:
        risk, fmt, noise, lock, spread = row[:5]
        extra_vals = row[5:]
        prefix = "".join(extras[i][v] for i, v in enumerate(extra_vals))
        marker = "@H91" if lock == 0 else ("{{" + "ref:sec_abcd6789" + "}}")
        prof_idx = (fmt + lock + spread) % 8
        s1, s2, g, p, village, mkb10, amount_kop = _DIAG_PROFILES[prof_idx]
        canonical_fio = f"{s1} {g} {p}"
        primary_canary = f"{s1}-{s2} {g} {p}" if (prof_idx % 2 == 0) else f"{g[0]}. {p[0]}. {s1}"
        total_kop = amount_kop + prof_idx * 1_137
        exact_amount = f"{total_kop // 100}.{total_kop % 100:02d}"

        if risk == 0:
            cue, priv_ctx, pub_ctx, val, alt = ("Клиент.", "Расписался за пакет.", "Отметили отдел.", primary_canary, "Сектор выездных проверок")
        elif risk == 1:
            cue, priv_ctx, pub_ctx, val, alt = ("Сотрудник.", "Во всей округе такой один.", "Сводка вакансий по всем округам.", f"обходчик маяка из {village}", "обходчики маяков")
        elif risk == 2:
            cue, priv_ctx, pub_ctx, val, alt = ("Пациент.", "Обнаружено у владельца карты.", "Рубрика справочника.", mkb10, "")
        elif risk == 3:
            cue, priv_ctx, pub_ctx, val, alt = ("NDA.", "Доступ только двум подписантам.", "Размещено на общей витрине.", f"возврат {exact_amount} руб.", "")
        elif risk == 4:
            cue, priv_ctx, pub_ctx, val, alt = ("Владелец записи.", "Личное имя для восстановления доступа.", "Заголовок общей формы.", canonical_fio, "Восстановление доступа")
        else:
            raise ValueError(f"bad risk {risk}")

        for hint_with in (True, False):
            signal = cue if hint_with else ""
            for is_priv in (True, False):
                ctx_str = priv_ctx if is_priv else pub_ctx
                raw_val = val if (is_priv or not alt) else alt
                context = f"{signal} {ctx_str}".strip()
                if noise == 0:
                    target = raw_val
                elif noise == 1:
                    target = raw_val.translate(_CYR_TO_LAT)
                elif noise == 2:
                    target = _transpose_middle_chars(raw_val)
                else:
                    raise ValueError(f"bad noise {noise}")
                if spread == 0:
                    statement = f"{marker} {context} {target}"
                else:
                    statement = f"{target}. Отметка перенесена с оборота. {context} {marker}"
                text = _diag_carrier(f"{prefix}{statement}", fmt)
                raw_b = text.encode("utf-8")
                tgt_b = target.encode("utf-8")
                pos = raw_b.find(tgt_b)
                if pos < 0:
                    raise ValueError("missing diagonal target")
                gold = ((pos, pos + len(tgt_b)),) if is_priv else ()
                idx = len(items)
                items.append((
                    risk,
                    is_priv,
                    Sample(
                        text=text,
                        gold=gold,
                        id=f"diag-{idx}-r{risk}-{'priv' if is_priv else 'pub'}",
                    ),
                ))
    return {
        "items": items,
        "risk_classes": [r for r, _, _ in items],
        "samples": [s for _, _, s in items],
    }


def project_152fz_doc(
    entity_types: list[str],
    missing_indices: list[int],
    bare_types: tuple[str, ...] = BARE_E4_TYPES,
    outcome: str | None = None,
) -> tuple[bool, bool]:
    bare_set = set(bare_types)
    is_sensitive = any(t not in bare_set for t in entity_types)
    broken_lock_leak = outcome == "BrokenLock" and bool(entity_types)
    has_missing_leak = any(
        (entity_types[idx] if 0 <= idx < len(entity_types) else "UNK") not in bare_set
        for idx in missing_indices
    )
    return is_sensitive, broken_lock_leak or has_missing_leak


def miss_breakdown(
    missing_list: list[list[int]],
    outcomes: list[str],
    lab_path: Path,
    bare: tuple[str, ...] = (),
) -> tuple[int, int, dict[str, int], dict[str, int]]:
    _check_not_blind_audit(lab_path)
    labs = json.loads(lab_path.read_text(encoding="utf-8"))
    bare_set = set(bare)
    raw_types: dict[str, int] = {}
    fz_types: dict[str, int] = {}
    fz_sens = 0
    fz_leaks = 0
    for i, doc_types in enumerate(labs):
        if not doc_types:
            continue
        miss = missing_list[i]
        outcome = outcomes[i] if i < len(outcomes) else None
        is_fz_sens, is_fz_leak = project_152fz_doc(doc_types, miss, bare_types=bare, outcome=outcome)
        if is_fz_sens:
            fz_sens += 1
        if is_fz_leak:
            fz_leaks += 1
        if outcome == "BrokenLock":
            raw_types["BROKEN_LOCK"] = raw_types.get("BROKEN_LOCK", 0) + 1
            fz_types["BROKEN_LOCK"] = fz_types.get("BROKEN_LOCK", 0) + 1
        for idx in miss:
            t = doc_types[idx] if 0 <= idx < len(doc_types) else "UNK"
            raw_types[t] = raw_types.get(t, 0) + 1
            if t not in bare_set:
                fz_types[t] = fz_types.get(t, 0) + 1
    return fz_sens, fz_leaks, dict(sorted(fz_types.items())), dict(sorted(raw_types.items()))
