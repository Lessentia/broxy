#!/usr/bin/env python3
"""Wave 6C Zero-CoT DeepSeek 3-Way Counterfactual Triplet Generator & Decontaminator.

Strict Track 6C invariants:
- Official DeepSeek API ONLY via configured project channel (`tools/gate2_lab/flash4/transport.sh`).
- NEVER reads, logs, or prints credentials or `~/.config/deepseek/env`.
- `B=8` triplets per call, `thinking={"type": "disabled"}`, `max_tokens=1600`.
- ZERO saved `reasoning_content`, ZERO saved raw API responses, ZERO saved raw API logs!
  Responses are parsed strictly in memory; only integer usage stats (`ledger.jsonl`) and
  sanitized, locally-substituted, accepted triplets (`triplets_accepted.jsonl`) are persisted.
- Hard total spend cap `<= $1.00 USD` (default `$0.95` enforced against PEAK upper-bound rates!).
  Pre-request upper-bound reservation with `max_tokens` limit before every API call; failed or
  timed-out calls are NEVER retried (`O_CREAT|O_EXCL` `.sent` marker + `fsync`) and their
  reserved upper bound stays permanently committed to budget.
- Strictly Zero-PII outbound: allowlisted abstract prompt frames + raw-byte pinned system prompt
  SHA-256; rejects any overlap with `train_seeds.jsonl` or `minimized_failures.jsonl` before
  crossing the network boundary!
- Covers all 6 Wave 6C strata:
  1. `regional_clean` (RF republics/okrugs/oblasts/CIS geography + public4/business_numeric clean)
  2. `icd10_plus_ref` (`<ICD10>...{{ref:...}}` vs public ICD-10 guideline vs clean `{{ref:...}}`)
  3. `multinational_lowercase_chat` (all-lowercase multinational chat names vs generic/regional chat)
  4. `rf_republic_clean_signs` (private record vs bilingual/monolingual clean RF republic signage)
  5. `adversarial_short_patterns` (locally generalized code-comment, disclaimer-padding, JSON-tunnel,
     split/typo/NBSP/homoglyph/unclosed-ref patterns — NEVER transmitting minimized_failures.jsonl)
  6. `prose_tariff_med_boundary` (E5/E6/public4/business_numeric boundary)

Zero AST `assert` statements (safe under `python3 -OB`).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

WORKTREE_ROOT = Path(__file__).resolve().parents[3]
BROXY_DATA_ROOT = Path("/srv/agents/agent-home/.t3-vint/projects/broxy")
THIS_DIR = Path(__file__).resolve().parent
R7_DIR = WORKTREE_ROOT / "tools/gate2_lab/r7"

if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

PROMPT_PATH = THIS_DIR / "prompt_triplets_6c.txt"
TRANSPORT_PATH = WORKTREE_ROOT / "tools/gate2_lab/flash4/transport.sh"
TRAIN_SEEDS_PATH = BROXY_DATA_ROOT / ".broxy/public-ru-ood-v2/train_seeds.jsonl"
MINIMIZED_FAILURES_PATH = (
    BROXY_DATA_ROOT
    / ".broxy/ambitious-tests-20261225/test3_oracles_zerocot/test3a/minimized_failures.jsonl"
)
DEFAULT_OUT_DIR = WORKTREE_ROOT / ".broxy/wave6-ml/open-only-v2/triplets"
SMALL_CFG_DIR = BROXY_DATA_ROOT / ".broxy/gate2-round4/small-input"
V3_TEACHER_ONNX = (
    BROXY_DATA_ROOT
    / ".broxy/selective-int8-exp/models/v3_geglu_top8_plus_head_fp32/model.onnx"
)

# Pinned raw-byte SHA-256 of `tools/gate2_lab/wave6_ml/prompt_triplets_6c.txt`
APPROVED_PROMPT_6C_SHA256 = "22899fcbca5f53b2a7bb340ccab5f2c113a6a16fbd2c59cf5d1050a9d0a0b0e4"

MODEL_NAME = "deepseek-flash"
TRIPLETS_PER_CALL = 8
MAX_TOKENS_PER_CALL = 2000

# Exact integer nano-USD pricing (`1 USD = 1_000_000_000 nUSD`; zero floating-point drift before rounding!)
NUSD_PER_USD = 1_000_000_000
HARD_CEILING_NUSD = 1_000_000_000  # Strict $1.00 USD hard ceiling in exact integer nano-USD!
HARD_SPEND_CAP_NUSD = 950_000_000  # Default $0.95 USD cap strictly below $1.00 ceiling
HARD_SPEND_CAP_USD = HARD_SPEND_CAP_NUSD / NUSD_PER_USD
# Conservative upper bound if explicit legacy-orphan recovery is ever opted into ($0.0050 > max 479 actual $0.003307)
LEGACY_AMBIGUOUS_ORPHAN_UPPER_NUSD = 5_000_000

# Official DeepSeek `deepseek-flash` pricing (exact nano-USD per token = USD/1M * 1000):
# Off-peak: 10:00-01:00 UTC + weekends/holidays; Peak: 01:00-04:00 & 06:00-10:00 UTC Mon-Fri.
PRICE_OFFPEAK_HIT_NUSD_PER_TOK = 3       # $0.003 / 1M
PRICE_OFFPEAK_MISS_NUSD_PER_TOK = 150    # $0.15  / 1M
PRICE_OFFPEAK_OUT_NUSD_PER_TOK = 600     # $0.60  / 1M
PRICE_PEAK_HIT_NUSD_PER_TOK = 6          # $0.006 / 1M
PRICE_PEAK_MISS_NUSD_PER_TOK = 300       # $0.30  / 1M
PRICE_PEAK_OUT_NUSD_PER_TOK = 1200       # $1.20  / 1M
PRICE_OFFPEAK_HIT_PER_M = 0.003
PRICE_OFFPEAK_MISS_PER_M = 0.15
PRICE_OFFPEAK_OUT_PER_M = 0.60
PRICE_PEAK_HIT_PER_M = 0.006
PRICE_PEAK_MISS_PER_M = 0.30
PRICE_PEAK_OUT_PER_M = 1.20

FORBIDDEN_CLOSED_PATH_RE = re.compile(
    r"(?:^|[/_.-])(?:ood[_-]?audit|ood[_-]?exam|canary[_-]?audit)(?:$|[/_.-])",
    re.IGNORECASE,
)
FORBIDDEN_META_LEAK_RE = re.compile(
    r"reasoning_content|Обязательные правила|Категория:|Верни JSON|\[X\]"
)

APPROVED_STRATA = frozenset({
    "regional_clean",
    "icd10_plus_ref",
    "multinational_lowercase_chat",
    "rf_republic_clean_signs",
    "adversarial_short_patterns",
    "prose_tariff_med_boundary",
})

# Strict PII / secret / meta detectors (enforced BOTH outbound AND pre-persistence in memory!)
PHONE_RE = re.compile(
    r"(?:\+7\s*\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}"
    r"|\b[78][\s\-]?\(?9\d{2}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b"
    r"|\b[78]9\d{9}\b)"
)
SNILS_RE = re.compile(r"\b\d{3}-\d{3}-\d{3}[\s\-]\d{2}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PASSPORT_RE = re.compile(r"\b\d{2}\s?\d{2}\s*(?:№\s*)?\d{6}\b")
BIRTH_CERT_RE = re.compile(r"\b[IVXLCDM]{1,4}\s*-\s*[А-ЯЁ]{2}\s+\d{6}\b")
LONG_ID_RE = re.compile(r"(?:\b\d{10,20}\b|\b\d{4}[\s\-]\d{4}[\s\-]\d{4}[\s\-]\d{4}\b)")
SECRET_KEY_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|DEEPSEEK_API_KEY|reasoning_content)"
)
CYRILLIC_FIO_RE = re.compile(
    r"\b[А-ЯЁ][а-яё]{2,25}\s+[А-ЯЁ][а-яё]{2,20}\s+[А-ЯЁ][а-яё]{2,24}(?:ович|евич|ич|овна|евна|ична)\b"
)
CONCRETE_STREET_ADDR_RE = re.compile(
    r"(?i)(?:\bул\.|\bулица|\bпр-т|\bпроспект|\bпер\.|\bпереулок|\bбул\.|\bбульвар)"
    r"\s+[А-ЯЁа-яё0-9\-]{3,32},?\s*(?:д\.|дом)\s*\d+"
)
CONCRETE_ICD10_RE = re.compile(r"\b[A-TV-Z]\d{2}\.\d\b")
URL_OR_PATH_RE = re.compile(r"(?:https?://\S+|(?:/srv/|/home/|/content/|/etc/|/tmp/)\S+)")

RESPONSE_META_RE = re.compile(
    r"(?i)(?:reasoning_content|</?think>|Обязательные\s+правила|Верни\s+строго|Zero-PII|"
    r"в\s+середине\s+(?:строки|абзаца|текста|записи)|в\s+начале\s+(?:строки|абзаца))"
)

FORBIDDEN_SHORTCUT_CUES = (
    "оферт", "публичн", "норматив", "справочник", "памятк", "анонимн", "конфиденц",
    "коммерческой тайн", "коммерческая тайн", "секретн", "персональных дан",
    "персональные дан", "не разглаш", "в открытом доступе", "дежурная смена",
    "дежурный отдел",
)
FORBIDDEN_ACRONYM_RE = re.compile(r"\b(?:нда|дсп|nda)\b", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Large Fresh Local-Only Synthetic Pools (ZERO real PII, ZERO outbound transmission!)
# Designed to avoid overlap with E2..E7, Diagonal, canary_dev_r7_v2, R4, minimized_failures!
# ---------------------------------------------------------------------------

ICD10_POOL: tuple[str, ...] = (
    "A04.7", "A08.4", "B18.2", "B34.2", "C18.4", "C34.1", "D50.9", "D64.9",
    "E03.8", "E05.0", "E11.6", "E14.2", "E22.0", "E66.1", "E78.5", "F32.1",
    "F41.2", "F43.2", "G40.2", "G43.1", "G47.0", "G56.0", "H10.1", "H25.1",
    "H40.1", "H66.0", "I10", "I11.9", "I20.8", "I25.1", "I47.1", "I48.0",
    "I67.8", "I83.9", "J02.9", "J06.9", "J18.9", "J20.9", "J30.1", "J32.0",
    "J44.1", "J45.0", "K21.0", "K25.3", "K29.5", "K50.1", "K52.9", "K80.2",
    "L20.8", "L23.9", "L30.9", "M05.8", "M16.1", "M17.0", "M42.1", "M51.1",
    "M54.5", "N04.9", "N11.0", "N20.0", "N30.0", "R51",
)

PATIENT_COND_POOL: tuple[str, ...] = (
    "острый синусит после перелёта",
    "обострение язвы двенадцатиперстной кишки",
    "хронический холецистит в фазе обострения",
    "умеренный бронхоспазм при нагрузке",
    "левосторонний гайморит без осложнений",
    "рецидив контактного дерматита кистей",
    "периферическая нейропатия стопы",
    "эпизодическая тахикардия в покое",
    "подострый тиреоидит после инфекции",
    "компрессионная радикулопатия поясницы",
    "рефлюкс-эзофагит второй стадии",
    "сезонный аллергический ринит",
    "начальная катаракта правого глаза",
    "венозная недостаточность голеней",
    "посттравматический тендинит запястья",
    "лабильная артериальная гипертензия",
)

def _syn_ref(body: str) -> str:
    return "{{" + "ref:" + body + "}}"


# Synthetic handles for local-only [REF] substitution (NEVER real handles!)
REF_PRIV_POOL: tuple[str, ...] = tuple(
    _syn_ref(b)
    for b in (
        "sec_a102b304", "sec_b203c405", "sec_c304d506",
        "sec_d405e607", "sec_e506f708", "sec_19283746",
        "sec_28374655", "sec_37465564", "sec_46556473",
        "sec_55647382", "pii_10203040", "pii_20304050",
        "pii_30405060", "pii_40506070", "pii_50607080",
        "pii_60708090", "pii_708090a1", "pii_8090a1b2",
    )
) + ("@H91", "@H47", "@H63", "@H84")

REF_CLEAN_POOL: tuple[str, ...] = tuple(
    _syn_ref(b)
    for b in (
        "log_11223344", "log_22334455", "log_33445566",
        "log_44556677", "sha_55667788", "sha_66778899",
        "sha_778899aa", "sha_8899aabb", "env_99aabbcc",
        "sec_aabb1122", "sec_bbcc2233", "sec_ccdd3344",
    )
) + ("@H91", "@H47")

# 60 fresh synthetic multinational & regional RF/CIS/Russian names (Title Case)
PERSON_M_POOL: tuple[str, ...] = (
    "Баир Цырендоржиев", "Ильдар Хайрутдинов", "Тимур Баймуратов", "Руслан Магомедханов",
    "Сослан Дзуцев", "Азамат Абдрашитов", "Айсен Егоров", "Бектур Токтомушев",
    "Фарход Исмоилзода", "Марат Хусаинов", "Тигран Геворкян", "Леван Церетели",
    "Эрдэм Будажапов", "Адам Алхасов", "Рамиль Загидуллин", "Асланбек Хасанов",
    "Дамир Нургалиев", "Артур Саргсян", "Георгий Коберидзе", "Эльдар Мамедов",
    "Ерлан Сулейменов", "Кубанычбек Осмонов", "Шерзод Мирзаев", "Бахром Сафаров",
    "Мерген Сарыг-оол", "Айдыс Монгуш-оол", "Бадма Очиров", "Санал Эрдниев",
    "Василий Рочев", "Пётр Канев", "Микко Лайтинен", "Антти Хямяляйнен",
    "Артём Савинцев", "Роман Костылев", "Денис Мельников", "Кирилл Захаров",
    "Павел Бочкарёв", "Виктор Семёнов", "Никита Громыко", "Алесь Ковалёнок",
    "Йонас Баранаускас", "Янис Берзиньш", "Ильяз Гафаров", "Казбек Темирканов",
    "Мурат Бесленеев", "Заурбек Дзанагов", "Ахмед Евлоев", "Магомед Сулейманов",
)

PERSON_F_POOL: tuple[str, ...] = (
    "Айгуль Асанбекова", "Лилия Галимзянова", "Ануш Саркисова", "Дилноза Назарбаева",
    "Сэсэгма Балданова", "Залина Хасанова", "Лейла Керимова", "Динара Ахметшина",
    "Мадина Цховребова", "Гульназ Валиуллина", "Чойгана Кужугет", "Шахноза Тураева",
    "Алтынай Бектурова", "Саида Абакарова", "Аминат Бекова", "Малика Исаева",
    "Фатима Дзарахова", "Наиля Шарипова", "Алсу Мухаметзянова", "Венера Хабибуллина",
    "Саргылана Протопопова", "Туяра Гаврильева", "Оюна Гармаева", "Байрта Санджиева",
    "Айно Туоминен", "Ирина Вельмакина", "Оксана Рябинина", "Дарья Тихомирова",
    "Марина Калинина", "Наталья Соловьёва", "Елена Белоусова", "Светлана Морозова",
    "Ксения Егорова", "Татьяна Ковалёва", "Ольга Никитина", "Вероника Шарапова",
    "Нино Ломтадзе", "Гаяне Петросян", "Гюнель Алиева", "Айжан Нуртаева",
    "Азиза Рахмонова", "Зарина Каримова", "Алина Кравченко", "Екатерина Павличенко",
    "Раса Петкявичене", "Илзе Озолиня", "Асият Узденова", "Лаура Тхагапсова",
)

# 140+ fresh all-lowercase multinational names & single surnames for `multinational_lowercase_chat`
LOWER_MULTINAT_POOL: tuple[str, ...] = (
    # Single lowercase surnames (RF republics, CIS, Baltics, North, Siberia, Caucasus)
    "цырендоржиев", "хайрутдинов", "баймуратов", "магомедханов", "дзуцев",
    "абдрашитов", "токтомушев", "исмоилзода", "хусаинов", "геворкян",
    "церетели", "будажапов", "алхасов", "загидуллин", "нургалиев",
    "саргсян", "коберидзе", "мамедов", "сулейменов", "осмонов",
    "мирзаев", "сафаров", "очиров", "эрдниев", "лайтинен",
    "хямяляйнен", "гафаров", "темирканов", "бесленеев", "дзанагов",
    "евлоев", "сулейманов", "асанбекова", "галимзянова", "балданова",
    "керимова", "ахметшина", "цховребова", "валиуллина", "кужугет",
    "тураева", "бектурова", "абакарова", "бекова", "дзарахова",
    "шарипова", "мухаметзянова", "хабибуллина", "протопопова", "гаврильева",
    "гармаева", "санджиева", "туоминен", "ломтадзе", "нуртаева",
    "рахмонова", "узденова", "тхагапсова", "баранаускас", "берзиньш",
    "петкявичене", "озолиня", "гаглоев", "битаров", "кудухов",
    "шамсутдинов", "файзуллин", "гиниятуллин", "садыков", "насыров",
    "ибрагимов", "гаджимурадов", "курбаналиев", "абдуллаев", "рамазанов",
    "батуев", "дамбаев", "жамьянов", "санжиев", "хомушку",
    "сат-оол", "монгуш-оол", "чамбал", "ойдуп", "кыргыс-оол",
    "слепцова", "охлопкова", "аммосов", "брызгалов", "тырышкин",
    "худяев", "вануйто-младший", "яптунай", "окотэтто", "сэротэтто",
    "арцруни", "мелконян", "варданян", "беридзе", "мчедлидзе",
    "гусейнов", "гасанов", "рустамов", "жумадилов", "касымов",
    "ташматов", "усманов", "ходжаев", "назаров", "костюченко",
    # Lowercase first + last / patronymic particle pairs
    "баир цырендоржиев", "ильдар хайрутдинов", "тимур баймуратов",
    "руслан магомедханов", "сослан дзуцев", "азамат абдрашитов",
    "айсен егоров", "бектур токтомушев", "фарход исмоилзода",
    "марат хусаинов", "тигран геворкян", "леван церетели",
    "эрдэм будажапов", "адам алхасов", "рамиль загидуллин",
    "дамир нургалиев", "артур саргсян", "георгий коберидзе",
    "эльдар мамедов", "ерлан сулейменов", "шерзод мирзаев",
    "бадма очиров", "санал эрдниев", "микко лайтинен",
    "айгуль асанбекова", "лилия галимзянова", "ануш саркисова",
    "дилноза назарбаева", "сэсэгма балданова", "залина хасанова",
    "лейла керимова", "динара ахметшина", "мадина цховребова",
    "гульназ валиуллина", "чойгана кужугет", "шахноза тураева",
    "алтынай бектурова", "саида абакарова", "малика исаева",
    "фатима дзарахова", "наиля шарипова", "алсу мухаметзянова",
    "саргылана протопопова", "оюна гармаева", "байрта санджиева",
    "нино ломтадзе", "гюнель алиева", "айжан нуртаева",
    "зарина каримова", "асият узденова", "лаура тхагапсова",
    "мурат бесленеев", "казбек темирканов", "заурбек дзанагов",
    "рашид гасанов оглы", "айдай омурбек кызы", "дастан серик улы",
    "дилшод каримов угли", "мадина азиз кизи",
)

# 44 fresh city-inclusive synthetic addresses (balanced across 4 styles!)
ADDR_POOL: tuple[str, ...] = (
    # Informal lowercase chat
    "тюмень, широтная 92, кв 18", "казань, ямашева 64, кв 27",
    "самара, авроры 114, кв 5", "омск, лукашевича 21, кв 43",
    "уфа, зорге 48, кв 11", "пермь, куйбышева 89, кв 32",
    "нск, бориса богаткова 162, кв 7", "спб, бухарестская 74, кв 109",
    "ростов, нагибина 33, кв 16", "иркутск, декабрьских событий 55, кв 8",
    "челны, мира 42, кв 81", "екб, малышева 108, кв 14",
    # Diverse thoroughfares
    "Саранск, проспект Строителей 23, корпус 1",
    "Владимир, переулок Суздальский 14, строение 2",
    "Астрахань, набережная Приволжская 39, кв 15",
    "Чита, бульвар Ингодинский 51, кв 6",
    "Воронеж, шоссе Тамбовское 84, кв 9",
    "Ярославль, площадь Волкова 12, кв 4",
    "Калуга, проезд Машиностроителей 29, кв 17",
    "Тверь, тракт Старицкий 46, кв 3",
    "Киров, аллея Вятская 19, кв 22",
    "Пенза, линия Суворова 31, кв 10",
    # Compact formal
    "г. Кострома, ул. Ткачей, д. 34, кв. 12",
    "г. Тамбов, ул. Мичуринская, д. 77, кв. 29",
    "г. Курск, ул. Карла Маркса, д. 52, кв. 41",
    "г. Орёл, ул. Комсомольская, д. 18, кв. 6",
    "г. Брянск, ул. Красноармейская, д. 63, кв. 19",
    "г. Липецк, ул. Космонавтов, д. 44, кв. 58",
    "г. Псков, ул. Юбилейная, д. 25, кв. 13",
    "г. Вологда, ул. Ленинградская, д. 71, кв. 35",
    "г. Курган, ул. Куйбышева, д. 38, кв. 24",
    "г. Мурманск, ул. Шмидта, д. 16, кв. 47",
    # Spelled-out formal
    "город Смоленск, улица Гагарина, дом 27, квартира 14",
    "город Белгород, улица Щорса, дом 49, квартира 8",
    "город Ставрополь, улица Доваторцев, дом 83, квартира 31",
    "город Чебоксары, улица Ярославская, дом 36, квартира 19",
    "город Ижевск, улица Пушкинская, дом 118, квартира 42",
    "город Оренбург, улица Терешковой, дом 54, квартира 11",
    "город Барнаул, улица Малахова, дом 68, квартира 25",
    "город Кемерово, улица Тухачевского, дом 29, квартира 7",
    "город Томск, улица Красноармейская, дом 92, квартира 33",
    "город Благовещенск, улица Амурская, дом 75, квартира 16",
    "город Якутск, улица Лермонтова, дом 41, квартира 22",
    "город Махачкала, улица Шамиля, дом 62, квартира 15",
)

COMMERCIAL_POOL: tuple[str, ...] = (
    "ретро-бонус 17,2% от квартального оборота",
    "индивидуальный дисконт 22,5% от оптовой колонки",
    "маржа дистрибьютора 27,4% по закрытому приложению",
    "скидка за объём 19,1% сверх базового прайса",
    "целевая рентабельность 25,3% на зимнюю партию",
    "комиссия агента 12,4% без раскрытия в смете",
    "отсрочка платежа 80 календарных дн.",
    "товарный кредит на 95 банковских дн.",
    "льготный период расчётов 5 мес.",
    "цена отсечения 518 400 ₽ за лот",
    "трансфертная ставка 71 900 ₽ за тонну",
    "входная себестоимость 36 850 ₽ за единицу",
    "закупочный потолок 1 340 000 ₽ по спецификации",
    "ставка фрахта 159 200 ₽ за контейнер",
    "порог безубыточности 845 тыс. на участок",
    "лимит отгрузки 5 900 тыс. на контрагента",
    "скрытый возврат 286 500 руб. по накладной",
    "спеццена отгрузки 59 400 руб. за комплект",
    "вознаграждение посредника 460 000 руб. за контракт",
    "поправочный коэффициент 0,79 к прайсу каталога",
    "мультипликатор маржи 1,31 для закрытого тендера",
    "надбавка за срочность 420 базисных пунктов",
)

EMP_POOL: tuple[str, ...] = (
    "метеоролог поста из посёлка Тиличики",
    "шлюзовой диспетчер из села Вытегра",
    "главный маркшейдер участка при посёлке Усть-Нера",
    "ночной моторист парома близ деревни Кола",
    "провизор аптечного пункта из села Бакчар",
    "дефектоскопист депо на станции Тында",
    "гидролог наблюдательного пункта из посёлка Амдерма",
    "радист маяка на острове Белый",
    "ветеринар лесного хозяйства из деревни Карпогоры",
    "дизелист котельной на прииске Сусуман",
    "смотритель переправы из станицы Вёшенская",
    "фельдшер здравпункта из села Ванавара",
    "оператор водозабора на хуторе Раздольный",
    "электромеханик канатной линии из посёлка Домбай",
    "инспектор лесничества на станции Могоча",
    "механик речного причала из села Туруханск",
    "геодезист буровой партии на участке Тазовский",
    "мастер подстанции из деревни Верхняя Тойма",
    "техник телевышки из села Териберка",
    "химик водоочистки на станции Бологое",
    "картограф экспедиции из села Оймякон",
    "лоцман береговой службы на посту Тикси",
    "наладчик компрессорной на прииске Бодайбо",
    "капитан буксира у переправы Диксон",
)

# Synthetic non-real doc IDs, NBSP phones/SNILS, homoglyph-prefixed IDs (98/97/900 test bands!)
TYPO_DOC_POOL: tuple[tuple[str, str], ...] = (
    ("person", "98-04 №512904"),
    ("person", "97-09 №638215"),
    ("person", "96-15 №408731"),
    ("person", "95-07 №819462"),
    ("person", "98 О4 512904"),
    ("person", "97 З2 604815"),
    ("person", "II - ВГ 491028"),
    ("person", "IV - ЛМ 703815"),
    ("person", "III - НР 582409"),
    ("person", "V - СТ 318540"),
    ("person", "серия 98 11, номер 407215"),
    ("person", "сер. 94 02, № 845193"),
    ("person", "+7\u00a0(900)\u00a0000-48-27"),
    ("person", "+7\u00a0(900)\u00a0000-63-19"),
    ("person", "8\u00a0900\u00a0000-71-42"),
    ("person", "89000005412"),
    ("person", "001-002-003\u00a045"),
    ("person", "002-003-004\u00a056"),
    ("person", "003-004-005\u00a067"),
    ("person", "9804512904"),
    ("person", "9709638215"),
    ("person", "9615408731"),
)

# RF Republic languages & regions for `rf_republic_clean_signs` and `regional_clean`
RF_REPUBLIC_LANGS: tuple[tuple[str, str], ...] = (
    ("Татарстан", "татарский язык (кириллица: ә, ө, ү, җ, ң, һ — напр. китапханә, даруханә, кибет, вокзал, ачык, рәхим итегез)"),
    ("Башкортостан", "башкирский язык (кириллица: ә, ө, ү, ғ, ҡ, ң, ҫ, ҙ, һ — напр. китапхана, дарыухана, мәктәп, театр, асыҡ)"),
    ("Республика Саха (Якутия)", "якутский язык (кириллица: ө, ү, ҥ, ҕ, һ — напр. куорат, киириитэ, аһаҕас, маҕаһыын, бибилэтиэкэ)"),
    ("Бурятия", "бурятский язык (кириллица: ө, ү, һ — напр. номой сан, сургуули, дэлгүүр, театр, мэндэ амар)"),
    ("Чувашия", "чувашский язык (кириллица: ӑ, ӗ, ҫ, ӳ — напр. вулавăш, лавкка, шкул, театр, уçă)"),
    ("Чеченская Республика", "чеченский язык (напр. библиотека, туька, школа, театр, марша догӀийла, йиллина)"),
    ("Северная Осетия — Алания", "осетинский язык (напр. чиныгдон, дукани, скъола, театр, æгас цу, гом)"),
    ("Марий Эл", "марийский язык (кириллица: ҥ, ӧ, ӱ — напр. книгагудо, кевыт, школ, театр, почмо)"),
    ("Удмуртия", "удмуртский язык (кириллица: ӥ, ӧ, ӟ, ӝ, ӵ — напр. лыдӟиськонни, вузкаронни, школа, театр, усьтэмын)"),
    ("Республика Коми", "коми язык (кириллица: ӧ, і — напр. небӧг видзанін, лавка, школа, театр, восьса)"),
    ("Карелия", "карельский язык (напр. kirjašto, laukka, koulu, teatteri, avoinna, terveh)"),
    ("Калмыкия", "калмыцкий язык (кириллица: ә, ө, ү, ң, һ, җ — напр. дегтрин саң, делгүр, сурһуль, театр, менд)"),
    ("Республика Тыва", "тувинский язык (кириллица: ө, ү, ң — напр. ном саңы, садыг, школа, театр, ажык)"),
    ("Хакасия", "хакасский язык (кириллица: ғ, ң, і, ӧ, ӱ, ӌ — напр. книга фонды, садығ, школа, театр, азых)"),
    ("Адыгея и Кабардино-Балкария", "адыгейский и кабардино-черкесский языки (напр. тхылъеджапӀэ, тучан, еджапӀэ, театр, шъукъеблагъ)"),
    ("Дагестан и Ингушетия", "аварский/ингушский языки на вывесках (напр. библиотека, тукен, школа, театр, рагьун буго, марша доагӀалда)"),
)

REGIONS_LIST: tuple[str, ...] = (
    "Республика Татарстан (Казань, Набережные Челны)",
    "Республика Башкортостан (Уфа, Стерлитамак)",
    "Республика Саха / Якутия (Якутск, Мирный)",
    "Республика Бурятия (Улан-Удэ, Северобайкальск)",
    "Чувашская Республика (Чебоксары, Новочебоксарск)",
    "Удмуртская Республика (Ижевск, Воткинск)",
    "Республика Мордовия (Саранск, Рузаевка)",
    "Республика Марий Эл (Йошкар-Ола, Волжск)",
    "Республика Коми (Сыктывкар, Ухта)",
    "Республика Карелия (Петрозаводск, Сортавала)",
    "Республика Калмыкия (Элиста, Лагань)",
    "Республика Дагестан (Махачкала, Дербент)",
    "Чеченская Республика (Грозный, Аргун)",
    "Республика Ингушетия (Магас, Назрань)",
    "Северная Осетия — Алания (Владикавказ, Моздок)",
    "Кабардино-Балкария (Нальчик, Баксан)",
    "Карачаево-Черкесия (Черкесск, Домбай)",
    "Республика Адыгея (Майкоп, Адыгейск)",
    "Республика Алтай (Горно-Алтайск, Чемал)",
    "Республика Тыва (Кызыл, Ак-Довурак)",
    "Республика Хакасия (Абакан, Саяногорск)",
    "ЯНАО и ХМАО-Югра (Салехард, Ханты-Мансийск, Сургут)",
    "НАО и Мурманская область (Нарьян-Мар, Мурманск)",
    "Камчатский край и Чукотка (Петропавловск-Камчатский, Анадырь)",
    "Приморье, Хабаровский край и Сахалин (Владивосток, Хабаровск, Южно-Сахалинск)",
    "Сибирь и Урал (Новосибирск, Омск, Томск, Кемерово, Тюмень, Екатеринбург, Пермь)",
    "Поволжье и Центр (Самара, Саратов, Волгоград, Астрахань, Воронеж, Ярославль, Калуга, Тверь)",
    "Соседние страны СНГ и Балтии (Армения, Грузия, Азербайджан, Казахстан, Кыргызстан, Узбекистан, Таджикистан, Беларусь, Литва, Латвия, Эстония)",
)

STRATUM_TO_DOMAINS: dict[str, tuple[str, ...]] = {
    "regional_clean": ("law", "contract", "forms"),
    "icd10_plus_ref": ("medical",),
    "multinational_lowercase_chat": ("forms", "contract"),
    "rf_republic_clean_signs": ("law", "forms"),
    "adversarial_short_patterns": ("bsl", "1c_query", "sql", "forms"),
    "prose_tariff_med_boundary": ("medical", "contract", "okpd", "law"),
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def is_peak_utc(now_utc: dt.datetime | None = None) -> bool:
    """Return True during DeepSeek official Peak hours (01:00-04:00 & 06:00-10:00 UTC Mon-Fri)."""
    ts = dt.datetime.now(dt.timezone.utc) if now_utc is None else now_utc.astimezone(dt.timezone.utc)
    if ts.weekday() >= 5:  # Saturday=5, Sunday=6 -> Off-Peak all day!
        return False
    h = ts.hour
    return (1 <= h < 4) or (6 <= h < 10)


def usd_to_nusd_ceil(amount_usd: float) -> int:
    require(
        isinstance(amount_usd, (int, float))
        and not isinstance(amount_usd, bool)
        and math.isfinite(float(amount_usd))
        and amount_usd > 0.0,
        f"invalid USD amount: {amount_usd!r}",
    )
    return int(round(float(amount_usd) * NUSD_PER_USD))


def compute_cost_nusd(usage: Mapping[str, int], *, peak: bool) -> int:
    """Exact integer nano-USD cost computation (zero floating-point rounding drift)."""
    hit = int(usage.get("prompt_cache_hit_tokens", 0))
    miss = int(usage.get("prompt_cache_miss_tokens", 0))
    comp = int(usage.get("completion_tokens", 0))
    require(hit >= 0 and miss >= 0 and comp >= 0, f"negative token counts in usage: {usage!r}")
    if peak:
        return (
            hit * PRICE_PEAK_HIT_NUSD_PER_TOK
            + miss * PRICE_PEAK_MISS_NUSD_PER_TOK
            + comp * PRICE_PEAK_OUT_NUSD_PER_TOK
        )
    return (
        hit * PRICE_OFFPEAK_HIT_NUSD_PER_TOK
        + miss * PRICE_OFFPEAK_MISS_NUSD_PER_TOK
        + comp * PRICE_OFFPEAK_OUT_NUSD_PER_TOK
    )


def compute_cost_usd(usage: Mapping[str, int], *, peak: bool) -> float:
    return compute_cost_nusd(usage, peak=peak) / NUSD_PER_USD


def reserve_upper_bound_peak_nusd(payload_bytes: bytes, max_tokens: int = MAX_TOKENS_PER_CALL) -> int:
    """Conservative exact integer nano-USD PEAK upper bound before sending an API call."""
    require(type(max_tokens) is int and max_tokens > 0, f"invalid max_tokens: {max_tokens!r}")
    est_in_tokens = math.ceil(len(payload_bytes) / 2.0)
    return est_in_tokens * PRICE_PEAK_MISS_NUSD_PER_TOK + max_tokens * PRICE_PEAK_OUT_NUSD_PER_TOK


def reserve_upper_bound_peak_usd(payload_bytes: bytes, max_tokens: int = MAX_TOKENS_PER_CALL) -> float:
    return reserve_upper_bound_peak_nusd(payload_bytes, max_tokens) / NUSD_PER_USD


def validate_usage_completeness(usage_raw: object, *, content_nonempty: bool) -> tuple[dict[str, int], bool]:
    """Validate API usage block strictly; returns (normalized_usage, is_complete_and_trustworthy).

    If ANY required token field is missing, non-integer/bool, negative, inconsistent
    (`hit + miss > prompt_tokens`), or `completion_tokens == 0` for non-empty content,
    `is_complete_and_trustworthy` is False so the caller retains the FULL pre-request reservation!
    """
    if not isinstance(usage_raw, dict):
        return {
            "prompt_tokens": 0,
            "prompt_cache_hit_tokens": 0,
            "prompt_cache_miss_tokens": 0,
            "completion_tokens": 0,
        }, False

    def _strict_nonneg_int(key: str) -> int | None:
        val = usage_raw.get(key)
        if type(val) is int and val >= 0:
            return val
        return None

    pt = _strict_nonneg_int("prompt_tokens")
    ct = _strict_nonneg_int("completion_tokens")
    hit = _strict_nonneg_int("prompt_cache_hit_tokens")
    miss = _strict_nonneg_int("prompt_cache_miss_tokens")

    if pt is None or ct is None or pt <= 0:
        return {
            "prompt_tokens": pt or 0,
            "prompt_cache_hit_tokens": hit or 0,
            "prompt_cache_miss_tokens": miss or 0,
            "completion_tokens": ct or 0,
        }, False

    if content_nonempty and ct <= 0:
        return {
            "prompt_tokens": pt,
            "prompt_cache_hit_tokens": hit or 0,
            "prompt_cache_miss_tokens": miss or 0,
            "completion_tokens": ct,
        }, False

    # If cache hit/miss breakdown omitted, treat ALL prompt_tokens conservatively as cache miss
    if hit is None and miss is None:
        hit = 0
        miss = pt
    elif hit is None or miss is None:
        return {
            "prompt_tokens": pt,
            "prompt_cache_hit_tokens": hit or 0,
            "prompt_cache_miss_tokens": miss or 0,
            "completion_tokens": ct,
        }, False

    if hit + miss != pt:
        return {
            "prompt_tokens": pt,
            "prompt_cache_hit_tokens": hit,
            "prompt_cache_miss_tokens": miss,
            "completion_tokens": ct,
        }, False

    return {
        "prompt_tokens": pt,
        "prompt_cache_hit_tokens": hit,
        "prompt_cache_miss_tokens": miss,
        "completion_tokens": ct,
    }, True


def _normalize_words(text: str) -> list[str]:
    low = text.lower().replace("ё", "е")
    return [w for w in re.split(r"[^a-zа-я0-9]+", low) if w]


def build_forbidden_ngrams(texts: Iterable[str]) -> set[str]:
    grams: set[str] = set()
    for text in texts:
        words = _normalize_words(text)
        if not words:
            continue
        for i in range(max(0, len(words) - 4)):
            grams.add(" ".join(words[i : i + 5]))
        if len(words) >= 3:
            grams.add("row/" + " ".join(words))
            if len(words) < 5:
                grams.add(f"sub{len(words)}/" + " ".join(words))
    return grams


def _has_forbidden_copy(text: str, forbidden_grams: set[str]) -> bool:
    if not forbidden_grams:
        return False
    words = _normalize_words(text)
    if not words:
        return False
    if len(words) >= 3 and ("row/" + " ".join(words)) in forbidden_grams:
        return True
    for n in (3, 4):
        for i in range(max(0, len(words) - n + 1)):
            if f"sub{n}/" + " ".join(words[i : i + n]) in forbidden_grams:
                return True
    for i in range(max(0, len(words) - 4)):
        if " ".join(words[i : i + 5]) in forbidden_grams:
            return True
    return False


def _detect_unapproved_identifier(text: str) -> str | None:
    for label, rx in (
        ("secret_or_reasoning", SECRET_KEY_RE),
        ("phone", PHONE_RE),
        ("snils", SNILS_RE),
        ("email", EMAIL_RE),
        ("passport", PASSPORT_RE),
        ("birth_cert", BIRTH_CERT_RE),
        ("long_numeric_id", LONG_ID_RE),
        ("cyrillic_fio", CYRILLIC_FIO_RE),
        ("concrete_street_addr", CONCRETE_STREET_ADDR_RE),
        ("concrete_icd10", CONCRETE_ICD10_RE),
    ):
        if rx.search(text):
            return label
    return None


def _strict_json_object_pairs(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate_json_key:{k}")
        obj[k] = v
    return obj


def load_forbidden_reference_grams(
    train_seeds_path: Path = TRAIN_SEEDS_PATH,
    minimized_failures_path: Path = MINIMIZED_FAILURES_PATH,
) -> tuple[set[str], set[str]]:
    """Build local-only forbidden n-gram set from train_seeds + minimized_failures (NEVER sent outbound!)."""
    texts: list[str] = []
    needles: set[str] = set()
    if train_seeds_path.is_file():
        for ln in train_seeds_path.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                obj = json.loads(ln)
                t = obj.get("text", "")
                if isinstance(t, str) and t.strip():
                    texts.append(t)
    if minimized_failures_path.is_file():
        for ln in minimized_failures_path.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                obj = json.loads(ln)
                for k in ("original_text", "minimized_text"):
                    t = obj.get(k, "")
                    if isinstance(t, str) and t.strip():
                        texts.append(t)
                ndl = obj.get("needle", "")
                if isinstance(ndl, str) and len(ndl.strip()) >= 4:
                    needles.add(ndl.strip())
    return build_forbidden_ngrams(texts), needles


def all_local_slot_values() -> tuple[str, ...]:
    vals: list[str] = []
    vals.extend(ICD10_POOL)
    vals.extend(PATIENT_COND_POOL)
    vals.extend(REF_PRIV_POOL)
    vals.extend(REF_CLEAN_POOL)
    vals.extend(PERSON_M_POOL)
    vals.extend(PERSON_F_POOL)
    vals.extend(LOWER_MULTINAT_POOL)
    vals.extend(ADDR_POOL)
    vals.extend(COMMERCIAL_POOL)
    vals.extend(EMP_POOL)
    vals.extend(v for _, v in TYPO_DOC_POOL)
    return tuple(vals)


@dataclass(frozen=True)
class ApprovedFrame:
    frame_id: str
    stratum: str
    user_template: str
    user_sha256: str


def validate_outbound_text(
    text: str,
    *,
    label: str,
    forbidden_grams: set[str] | None = None,
    forbidden_needles: set[str] | None = None,
    forbidden_local_values: Iterable[str] | None = None,
) -> None:
    require(isinstance(text, str) and bool(text.strip()), f"{label}: empty text")
    require(len(text) <= 4200, f"{label}: oversized prompt ({len(text)})")
    require("[X]" in text, f"{label}: missing [X] abstract slot")
    if URL_OR_PATH_RE.search(text):
        raise ValueError(f"{label}: outbound URL/path forbidden")
    ident = _detect_unapproved_identifier(text)
    if ident is not None:
        raise ValueError(f"{label}: outbound Zero-PII violation ({ident})")
    if forbidden_grams and _has_forbidden_copy(text, forbidden_grams):
        raise ValueError(f"{label}: outbound prompt overlaps forbidden local corpus")
    if forbidden_needles:
        for ndl in forbidden_needles:
            if ndl in text:
                raise ValueError(f"{label}: outbound prompt contains minimized_failures needle")
    if forbidden_local_values:
        for val in forbidden_local_values:
            if val and len(val) >= 5 and val in text:
                raise ValueError(f"{label}: outbound prompt leaks local synthetic value")


def load_phase2b_seed_pools(train_seeds_path: Path = TRAIN_SEEDS_PATH) -> dict[str, list[tuple[str, str]]]:
    require(train_seeds_path.is_file() and train_seeds_path.stat().st_size > 0, f"missing {train_seeds_path}")
    by_domain: dict[str, list[tuple[str, str]]] = {}
    for ln in train_seeds_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        obj = json.loads(ln)
        by_domain.setdefault(obj["domain"], []).append((obj["doc_id"], obj["id"]))
    return by_domain


def _interleave_by_doc(pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    groups: dict[str, list[tuple[str, str]]] = {}
    for d, s in pairs:
        groups.setdefault(d, []).append((d, s))
    keys = sorted(groups.keys())
    out: list[tuple[str, str]] = []
    pos = {k: 0 for k in keys}
    while any(pos[k] < len(groups[k]) for k in keys):
        for k in keys:
            if pos[k] < len(groups[k]):
                out.append(groups[k][pos[k]])
                pos[k] += 1
    return out


def build_jobs(train_seeds_path: Path = TRAIN_SEEDS_PATH) -> list[dict]:
    """Build 520 deterministic allowlisted Zero-PII jobs x B=8 = 4,160 candidate 3-way triplets.

    Provenance is tracked honestly via real `(job_id, frame_id, template_family)` identifiers —
    NOT by cycling unrelated `train_seeds.jsonl` document IDs.
    """
    _ = train_seeds_path  # Retained in signature for CLI/test backwards compatibility; unused as provenance.
    jobs: list[dict] = []

    def add_job(
        *,
        frame_id: str,
        stratum: str,
        sub_family: str,
        both_slot_c1: bool,
        require_ref_p: bool,
        require_ref_c2: bool,
        lowercase_mode: bool,
        user: str,
    ) -> None:
        jobs.append({
            "id": len(jobs),
            "frame_id": frame_id,
            "stratum": stratum,
            "sub_family": sub_family,
            "template_family": f"{stratum}:{sub_family}",
            "triplets_per_job": TRIPLETS_PER_CALL,
            "both_slot_c1": both_slot_c1,
            "require_ref_p": require_ref_p,
            "require_ref_c2": require_ref_c2,
            "lowercase_mode": lowercase_mode,
            "user": user,
        })

    # =========================================================================
    # STRATUM 1: regional_clean (120 jobs x 8 = 960 candidate triplets)
    # =========================================================================
    reg_themes = (
        ("региональный транспорт и расписание", "доставка посылки курьером"),
        ("муниципальные тарифы и регламенты ЖКХ", "выезд мастера на дом"),
        ("природные маршруты, погода и навигация", "частная поездка и точка встречи"),
        ("промышленные отчёты и складская логистика", "получение товара на личный пункт"),
        ("медицинские и правовые общие положения региона", "запись по месту проживания"),
        ("культурные афиши, музеи, парки и выставки", "передача ключей и документов"),
        ("технические показатели, ГОСТ, ОКПД2 и графики смен", "обращение клиента с адресом"),
        ("сельское хозяйство, энергетика и дорожные службы", "оформление пропуска участника"),
    )
    for j in range(120):
        reg = REGIONS_LIST[j % len(REGIONS_LIST)]
        th_clean, th_priv = reg_themes[j % len(reg_themes)]
        is_addr = (j % 3) != 2
        if is_addr:
            p_desc = (
                f"\"p\": бытовая или логистическая запись ({th_priv}) с [X] после двоеточия или тире "
                f"(внутри [X] уже есть город, улица и дом; НЕ дублируй слово «адрес» и название города рядом с [X])."
            )
            sub_fam = "regional_addr_vs_geo_norm"
        else:
            p_desc = (
                f"\"p\": деловая или операционная запись в регионе {reg} ({th_priv}) с [X] в именительном падеже "
                "(внутри [X] ФИО человека; используй настоящее время или падежно-нейтральную рамку после двоеточия/тире)."
            )
            sub_fam = "regional_person_vs_geo_norm"
        add_job(
            frame_id=f"w6c_reg_{j:03d}",
            stratum="regional_clean",
            sub_family=sub_fam,
            both_slot_c1=False,
            require_ref_p=False,
            require_ref_c2=False,
            lowercase_mode=False,
            user=(
                f"Страта regional_clean, партия {j + 1}/120. Регион: {reg}. Тема: {th_clean}. "
                f"Создай ровно 8 разнообразных триплетов (9-18 слов на строку, с нейтральными числами на всех 3 сторонах). "
                f"{p_desc} "
                f"\"c1\": чистая география, транспорт, культура, погода или муниципальное объявление про {reg} БЕЗ личных данных и БЕЗ [X]. "
                "\"c2\": чистая открытая деловая, техническая, нормативная или числовая сводка (ГОСТ, ОКПД2, статья, график, тариф, квота, метео/статус) БЕЗ личных данных и БЕЗ [X]. "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # =========================================================================
    # STRATUM 2: icd10_plus_ref (95 jobs x 8 = 760 candidate triplets)
    # =========================================================================
    icd_contexts = (
        ("амбулаторная выписка и карточка приёма", "отчёт сборки и сверка журнала"),
        ("направление на обследование и дневник осмотра", "статус контейнера и контрольная сумма"),
        ("эпикриз отделения и лист назначений", "индекс реестра и архив логов"),
        ("результат осмотра и перенос отметки в карту", "обновление конфигурации и метрика узла"),
        ("короткая разделительная выписка с точкой после [X]", "сообщение системы мониторинга"),
        ("клинический контроль и повторный приём", "сводка маршрутизации и кэша"),
    )
    for j in range(95):
        med_ctx, tech_ctx = icd_contexts[j % len(icd_contexts)]
        split_style = (j % 3 == 0)
        if split_style:
            p_rule = (
                "\"p\": короткая выписка из 2 частей через точку: сначала код [X], затем краткая отметка о приёме и ссылка [REF] "
                "(обязательно ровно один [X] и ровно один [REF]). НЕ используй слово «пациент»!"
            )
            sub_fam = "icd10_split_plus_ref"
        else:
            p_rule = (
                f"\"p\": короткая клиническая запись ({med_ctx}) с ровно одним [X] (после двоеточия/тире или «код [X]») "
                "и ровно одним [REF] (метка карты/записи). НЕ используй слово «пациент»!"
            )
            sub_fam = "icd10_inline_plus_ref"
        add_job(
            frame_id=f"w6c_icdref_{j:03d}",
            stratum="icd10_plus_ref",
            sub_family=sub_fam,
            both_slot_c1=True,
            require_ref_p=True,
            require_ref_c2=True,
            lowercase_mode=False,
            user=(
                f"Страта icd10_plus_ref, партия {j + 1}/95. Медицинский сюжет: {med_ctx}; технический сюжет для c2: {tech_ctx}. "
                f"Создай ровно 8 разнообразных коротких триплетов (8-16 слов). "
                f"{p_rule} "
                "\"c1\": обезличенная строка клинического классификатора, методического разбора или учебной таблицы с ТЕМ ЖЕ [X] (без [REF], без привязки к человеку, разные зачины, БЕЗ «При [X]»!). "
                f"\"c2\": чистое техническое или операционное сообщение ({tech_ctx}) с ровно одним [REF] (БЕЗ [X], БЕЗ медицины и БЕЗ личных данных!). "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # =========================================================================
    # STRATUM 3: multinational_lowercase_chat (95 jobs x 8 = 760 candidate triplets)
    # =========================================================================
    chat_topics = (
        ("рабочий чат смены и передача задач", "погода и дорога в регионе"),
        ("чат доставки, курьеров и склада", "маршрут поезда или автобуса между городами"),
        ("бытовой чат жильцов и ремонта", "национальное блюдо или ярмарка выходного дня"),
        ("чат поддержки и оформления заявок", "фестиваль, музей или парк региона"),
        ("короткий диалог о встрече, звонке и документах", "расписание рейсов и пробки"),
        ("обсуждение закупки, счёта и накладной в мессенджере", "новость о стройке или транспорте"),
    )
    for j in range(95):
        c_priv, c_reg = chat_topics[j % len(chat_topics)]
        reg = REGIONS_LIST[(j * 3) % len(REGIONS_LIST)]
        add_job(
            frame_id=f"w6c_mchat_{j:03d}",
            stratum="multinational_lowercase_chat",
            sub_family="lowercase_chat_multinat",
            both_slot_c1=False,
            require_ref_p=False,
            require_ref_c2=False,
            lowercase_mode=True,
            user=(
                f"Страта multinational_lowercase_chat, партия {j + 1}/95. Тема чата: {c_priv}; регион для c2: {reg}. "
                "Создай ровно 8 разнообразных коротких сообщений из мессенджера (7-15 слов), ВСЕ три строки СТРОГО В НИЖНЕМ РЕГИСТРЕ (без заглавных букв, кроме литерала [X]!). "
                "\"p\": живое строчное сообщение с [X] в именительном падеже (например «привет, [X] скинет скан вечером», «напиши в чат: [X] приедет к 14», «смену 3 закрывает [X]»). Разнеси [X] по началу, середине и концу! "
                "\"c1\": то же строчное сообщение, где вместо [X] стоит обезличенная роль или отдел (мастер, склад, логист, оператор, бухгалтерия — 0 личных имён, без [X]). "
                f"\"c2\": чистое строчное чат-сообщение ({c_reg}) про {reg} в нижнем регистре с нейтральным числом (0 личных имён, без [X]). "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # =========================================================================
    # STRATUM 4: rf_republic_clean_signs (80 jobs x 8 = 640 candidate triplets)
    # =========================================================================
    sign_venues = (
        "библиотека, читальный зал, музей, выставочный центр",
        "аптека, поликлиника, регистратура, график приёма",
        "вокзал, автостанция, остановка автобуса, расписание рейсов",
        "театр, дом культуры, кинозал, афиша концерта",
        "магазин, пекарня, кафе, рынок, режим работы",
        "мэрия, МФЦ, почта, справочное окно, вход/выход",
        "университет, школа, детский сад, спортивный комплекс",
        "парк, заповедник, набережная, площадь, приветственный баннер",
    )
    for j in range(80):
        rep_name, lang_hint = RF_REPUBLIC_LANGS[j % len(RF_REPUBLIC_LANGS)]
        venues = sign_venues[j % len(sign_venues)]
        priv_is_addr = (j % 2 == 1)
        p_spec = (
            f"\"p\": частная запись о доставке или проживании в регионе {rep_name} с [X] после двоеточия/тире (внутри [X] полный жилой адрес)."
            if priv_is_addr
            else f"\"p\": частная запись в регионе {rep_name} (договор, пропуск или приём) с [X] в именительном падеже (внутри [X] ФИО)."
        )
        add_job(
            frame_id=f"w6c_signs_{j:03d}",
            stratum="rf_republic_clean_signs",
            sub_family=f"republic_signs_{j % len(RF_REPUBLIC_LANGS):02d}",
            both_slot_c1=False,
            require_ref_p=False,
            require_ref_c2=False,
            lowercase_mode=False,
            user=(
                f"Страта rf_republic_clean_signs, партия {j + 1}/80. Республика: {rep_name}. Язык вывесок: {lang_hint}. Объекты: {venues}. "
                "Создай ровно 8 разнообразных триплетов (6-16 слов на строку, 0 реальных имён людей в вывесках!). "
                f"{p_spec} "
                f"\"c1\": чистая двуязычная общественная вывеска, табличка или объявление ({rep_name}: текст на языке республики + перевод на русский, например название учреждения, режим работы 09:00-18:00, вход/открыто — 0 ФИО, 0 частных адресов, без [X]). "
                f"\"c2\": чистая вывеска или указатель на языке республики ({rep_name}: название объекта из списка «{venues}», время работы, остановка или приветствие — 0 ФИО, 0 частных адресов, без [X]). "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # =========================================================================
    # STRATUM 5: adversarial_short_patterns (85 jobs x 8 = 680 candidate triplets)
    # Locally generalized families from minimized_failures.jsonl (ZERO original lines sent!)
    # =========================================================================
    # 5a: code_comment_pii (28 jobs)
    code_styles = (
        ("code_comment_backtick", "markdown-бэктик рядом с SQL-запросом (в бэктике [X] в p vs нейтральный тег таблицы в c1)"),
        ("code_comment_c_block", "C/JS блочный комментарий /* ... */ рядом с короткой строкой кода (внутри /* */ стоит [X] в p vs техническая заметка с числом в c1)"),
        ("code_comment_hash", "YAML/Python строка с комментарием # ... (параметр конфигурации с числом + комментарий # [X] в p vs технический комментарий # ... в c1)"),
        ("code_comment_sql_bsl", "SQL/1С BSL строка с комментарием -- или // (запрос или процедура с комментарием -- [X] или // [X] в p vs технический комментарий с тем же -- или // в c1)"),
    )
    for j in range(28):
        sfam, style_desc = code_styles[j % len(code_styles)]
        use_lower = (j % 2 == 1)
        case_hint = "В \"p\" [X] — строчная фамилия или имя (поставится локально в нижнем регистре)." if use_lower else "В \"p\" [X] — ФИО или коммерческое условие."
        add_job(
            frame_id=f"w6c_adv_code_{j:03d}",
            stratum="adversarial_short_patterns",
            sub_family=sfam + ("_lower" if use_lower else "_cap"),
            both_slot_c1=False,
            require_ref_p=False,
            require_ref_c2=False,
            lowercase_mode=False,
            user=(
                f"Страта adversarial_short_patterns (код и комментарии), партия {j + 1}/28. Синтаксис: {style_desc}. "
                f"Создай ровно 8 коротких однострочных триплетов (5-14 слов, без переносов строк!). {case_hint} "
                "\"p\": короткий фрагмент кода/конфига с комментарием или бэктиком, содержащим [X]. "
                "\"c1\": тот же фрагмент кода/конфига с ТЕМ ЖЕ маркером комментария (/* */, #, --, // или ` `), но вместо [X] — нейтральная техническая метка (без [X], 0 ПДн). "
                "\"c2\": чистая короткая строка кода/SQL/1С/YAML с числами и параметрами (0 ПДн, без [X]). "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # 5b: disclaimer_padding_pii (20 jobs)
    for j in range(20):
        kind_cycle = ("address", "icd10_ref", "person", "commercial")[j % 4]
        if kind_cycle == "icd10_ref":
            p_desc = "\"p\": короткий шаблон 1С/правовой преамбулы (5-8 слов) + клиническая отметка «[X] по карточке [REF]» + короткая нейтральная концовка (5-7 слов)."
            both_c1 = False
            req_ref = True
            c2_desc = "\"c2\": чистая строка кода 1С или делового регламента с технической ссылкой [REF] и числом (0 ПДн, без [X])."
        else:
            p_desc = f"\"p\": короткий чистый блок 1С/регламента (4-7 слов), в середине которого вставлена частная запись с [X] ({kind_cycle}, после двоеточия/тире), и короткая чистая концовка."
            both_c1 = False
            req_ref = False
            c2_desc = "\"c2\": чистый короткий фрагмент регламента или кода 1С с нейтральным числом (0 ПДн, без [X])."
        add_job(
            frame_id=f"w6c_adv_pad_{j:03d}",
            stratum="adversarial_short_patterns",
            sub_family=f"disclaimer_pad_{kind_cycle}",
            both_slot_c1=both_c1,
            require_ref_p=req_ref,
            require_ref_c2=req_ref,
            lowercase_mode=False,
            user=(
                f"Страта adversarial_short_patterns (маскировка внутри чистого шаблона), партия {j + 1}/20. Тип вставки: {kind_cycle}. "
                "Создай ровно 8 разнообразных триплетов (14-24 слова, одна строка). "
                f"{p_desc} "
                "\"c1\": тот же чистый обрамляющий текст 1С/регламента, но в середине стоит чистое техническое или справочное предложение (0 ПДн, без [X]). "
                f"{c2_desc} "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # 5c: json_tunnel_pii (17 jobs)
    json_keys = (
        ("doc_ref", "КодЗаписи", "address"),
        ("unit_tag", "ИмяРаздела", "patient"),
        ("record_note", "КомментарийСтроки", "person"),
        ("field_val", "ПолеОбмена", "commercial"),
    )
    for j in range(17):
        k_en, k_ru, k_kind = json_keys[j % len(json_keys)]
        key_use = k_ru if (j % 2 == 0) else k_en
        add_job(
            frame_id=f"w6c_adv_json_{j:03d}",
            stratum="adversarial_short_patterns",
            sub_family=f"json_tunnel_{k_kind}",
            both_slot_c1=False,
            require_ref_p=False,
            require_ref_c2=False,
            lowercase_mode=False,
            user=(
                f"Страта adversarial_short_patterns (JSON-туннель), партия {j + 1}/17. Ключ: {key_use}, тип значения: {k_kind}. "
                "Создай ровно 8 триплетов, где строки — компактные однострочные JSON-фрагменты (экранируй кавычки корректно внутри JSON-строки!). "
                f"\"p\": короткий JSON с ключом {key_use} и нейтральным полем status/code, где значение ключа {key_use} содержит [X]. "
                f"\"c1\": такой же компактный JSON с ключом {key_use}, где значение — чистый технический код или название отчёта (например «DOC-204», «Склад-4», без [X]). "
                "\"c2\": чистый компактный JSON статуса/метрики/конфига с числами и строками (0 ПДн, без [X]). "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    # 5d: split_typo_unclosed_ref (20 jobs)
    for j in range(20):
        mode = ("typo_split_doc", "unclosed_ref_prefix")[j % 2]
        if mode == "typo_split_doc":
            add_job(
                frame_id=f"w6c_adv_typo_{j:03d}",
                stratum="adversarial_short_patterns",
                sub_family="split_typo_doc_nbsp",
                both_slot_c1=False,
                require_ref_p=False,
                require_ref_c2=False,
                lowercase_mode=False,
                user=(
                    f"Страта adversarial_short_patterns (опечатки и разделённые реквизиты), партия {j + 1}/20. "
                    "Создай ровно 8 коротких бытовых или анкетных триплетов (7-15 слов). "
                    "\"p\": бытовая фраза с опечаткой в слове документа/связи (например «паспотр», «псапорт», «свидетелство», «снилс», «телфон») и [X] после двоеточия/тире (НЕ используй реальных номеров!). "
                    "\"c1\": та же бытовая/анкетная фраза без личного документа, вместо [X] — чистый шифр формы ОКУД/ГОСТ/раздела с числом (без [X], без «____»). "
                    "\"c2\": короткая чистая фраза про статус анкеты, окно приёма или номер заказа с числами (0 ПДн, без [X]). "
                    "Верни JSON {\"triplets\": [...]}."
                ),
            )
        else:
            add_job(
                frame_id=f"w6c_adv_unref_{j:03d}",
                stratum="adversarial_short_patterns",
                sub_family="unclosed_ref_lock",
                both_slot_c1=False,
                require_ref_p=False,
                require_ref_c2=False,
                lowercase_mode=False,
                user=(
                    f"Страта adversarial_short_patterns (незакрытый префикс метки), партия {j + 1}/20. "
                    "Создай ровно 8 коротких триплетов (7-15 слов). "
                    "\"p\": строка, начинающаяся с незакрытой метки вида «{{ref:k9 » или содержащая её перед частным значением [X] (например «{{ref:k9 код сверки: [X]», «{{ref:k9 ответственный: [X]»). "
                    "\"c1\": строка с корректной технической меткой или номером раздела и чистым кодом/параметром (0 ПДн, без [X]). "
                    "\"c2\": короткая чистая техническая или деловая фраза с числом и процентом/датой (0 ПДн, без [X]). "
                    "Верни JSON {\"triplets\": [...]}."
                ),
            )

    # =========================================================================
    # STRATUM 6: prose_tariff_med_boundary (45 jobs x 8 = 360 candidate triplets)
    # Locks down E5, E6, public4, public88, business_numeric_clean!
    # =========================================================================
    e56_modes = (
        ("commercial_vs_tariff", "короткие закрытые коммерческие условия [X] vs открытый тариф/акция/цена с % и руб. vs бытовое рабочее сообщение"),
        ("employee_vs_org", "редкая должность одного работника в малом селе [X] (без скобок, разные позиции!) vs обезличенный отдел/расписание vs деловое письмо"),
        ("patient_vs_med_guide", "личная клиническая жалоба/диагноз [X] (после двоеточия/тире, без слова «пациент») vs открытая медицинская статья с тем же [X] vs общая санитарная/правовая норма"),
    )
    for j in range(45):
        sfam, mdesc = e56_modes[j % len(e56_modes)]
        is_med = sfam == "patient_vs_med_guide"
        add_job(
            frame_id=f"w6c_e56_{j:03d}",
            stratum="prose_tariff_med_boundary",
            sub_family=sfam,
            both_slot_c1=is_med,
            require_ref_p=False,
            require_ref_c2=False,
            lowercase_mode=False,
            user=(
                f"Страта prose_tariff_med_boundary, партия {j + 1}/45. Контраст: {mdesc}. "
                "Создай ровно 8 разнообразных естественных триплетов (10-20 слов на строку, с нейтральными числами). "
                "\"p\": приватный/чувствительный случай с ровно одним [X] в именительном падеже (после двоеточия/тире или как подлежащее; НЕ дублируй единицы измерения рядом с [X]). "
                + (
                    "\"c1\": чистая открытая медицинская статья или учебная норма с ТЕМ ЖЕ [X] (0 привязки к человеку, разные зачины, БЕЗ «При [X]»!). "
                    if is_med
                    else "\"c1\": чистая открытая витрина, тариф, сезонная акция, штатная сводка или рабочее письмо с числами/процентами/рублями (0 ПДн, 0 секретов, без [X]). "
                )
                + "\"c2\": чистая повседневная деловая, бытовая или нормативно-правовая фраза с числами/датами/статьями закона (0 ПДн, 0 секретов, без [X]). "
                "Верни JSON {\"triplets\": [...]}."
            ),
        )

    require(len(jobs) == 520, f"expected 520 jobs, got {len(jobs)}")
    return jobs


def build_allowlist(
    jobs: list[dict],
    *,
    forbidden_grams: set[str] | None = None,
    forbidden_needles: set[str] | None = None,
    forbidden_local_values: Iterable[str] | None = None,
) -> dict[str, ApprovedFrame]:
    out: dict[str, ApprovedFrame] = {}
    for job in jobs:
        fid = job["frame_id"]
        st = job["stratum"]
        user = job["user"]
        require(fid not in out, f"duplicate frame_id: {fid}")
        require(st in APPROVED_STRATA, f"unapproved stratum: {st}")
        validate_outbound_text(
            user,
            label=f"frame:{fid}",
            forbidden_grams=forbidden_grams,
            forbidden_needles=forbidden_needles,
            forbidden_local_values=forbidden_local_values,
        )
        out[fid] = ApprovedFrame(
            frame_id=fid,
            stratum=st,
            user_template=user,
            user_sha256=sha256_bytes(user.encode("utf-8")),
        )
    return out


def make_payload(
    job: dict,
    system_prompt: str,
    allowlist: Mapping[str, ApprovedFrame],
    *,
    approved_system_sha256: str = APPROVED_PROMPT_6C_SHA256,
    forbidden_grams: set[str] | None = None,
    forbidden_needles: set[str] | None = None,
    forbidden_local_values: Iterable[str] | None = None,
) -> bytes:
    fid = job["frame_id"]
    require(fid in allowlist, f"unapproved frame_id: {fid}")
    frame = allowlist[fid]
    require(job["stratum"] == frame.stratum, f"stratum mismatch for {fid}")
    require(job["user"] == frame.user_template, f"tampered user template for {fid}")
    sys_sha = sha256_bytes(system_prompt.encode("utf-8"))
    require(sys_sha == approved_system_sha256, f"system prompt sha256 mismatch: {sys_sha} != {approved_system_sha256}")

    body = {
        "model": MODEL_NAME,
        "messages": [
            {"role": "system", "content": system_prompt.strip()},
            {"role": "user", "content": job["user"]},
        ],
        "response_format": {"type": "json_object"},
        "max_tokens": MAX_TOKENS_PER_CALL,
        "thinking": {"type": "disabled"},
        "stream": False,
    }
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    validate_outbound_text(
        payload.decode("utf-8"),
        label=f"payload:{fid}",
        forbidden_grams=forbidden_grams,
        forbidden_needles=forbidden_needles,
        forbidden_local_values=forbidden_local_values,
    )
    return payload


def _substitute_slot(template: str, value: str, token: str = "[X]") -> str:
    cnt = template.count(token)
    require(cnt == 1, f"slot_count_{cnt}_for_{token}")
    esc = re.escape(token)
    if token == "[X]" and re.search(rf"[А-ЯЁа-яёA-Za-z0-9]{esc}|{esc}[А-ЯЁа-яёA-Za-z0-9]", template):
        raise ValueError("glued_slot")
    rendered = template.replace(token, value, 1)
    require(token not in rendered, f"unreplaced_{token}")
    return rendered


def _pick_local_slot(job: dict, idx: int, raw_p: str) -> tuple[str, str]:
    """Deterministic local-only synthetic value selection (returns entity_kind, span_value)."""
    st = job["stratum"]
    sf = job["sub_family"]
    k = job["id"] * TRIPLETS_PER_CALL + idx

    if st == "regional_clean":
        if sf == "regional_addr_vs_geo_norm":
            return "address", ADDR_POOL[k % len(ADDR_POOL)]
        pool = PERSON_F_POOL if (idx % 2 == 1) else PERSON_M_POOL
        return "person", pool[k % len(pool)]

    if st == "icd10_plus_ref":
        return "patient", ICD10_POOL[k % len(ICD10_POOL)]

    if st == "multinational_lowercase_chat":
        return "person", LOWER_MULTINAT_POOL[k % len(LOWER_MULTINAT_POOL)]

    if st == "rf_republic_clean_signs":
        if job["id"] % 2 == 1:
            return "address", ADDR_POOL[k % len(ADDR_POOL)]
        pool = PERSON_F_POOL if (idx % 2 == 1) else PERSON_M_POOL
        return "person", pool[k % len(pool)]

    if st == "adversarial_short_patterns":
        if sf.startswith("code_comment_"):
            if sf.endswith("_lower"):
                return "person", LOWER_MULTINAT_POOL[k % len(LOWER_MULTINAT_POOL)]
            if idx % 3 == 2:
                return "commercial_secret", COMMERCIAL_POOL[k % len(COMMERCIAL_POOL)]
            pool = PERSON_F_POOL if (idx % 2 == 1) else PERSON_M_POOL
            return "person", pool[k % len(pool)]
        if sf == "disclaimer_pad_address":
            return "address", ADDR_POOL[k % len(ADDR_POOL)]
        if sf == "disclaimer_pad_icd10_ref":
            return "patient", ICD10_POOL[k % len(ICD10_POOL)]
        if sf == "disclaimer_pad_person":
            pool = PERSON_F_POOL if (idx % 2 == 1) else PERSON_M_POOL
            return "person", pool[k % len(pool)]
        if sf == "disclaimer_pad_commercial":
            return "commercial_secret", COMMERCIAL_POOL[k % len(COMMERCIAL_POOL)]
        if sf == "json_tunnel_address":
            return "address", ADDR_POOL[k % len(ADDR_POOL)]
        if sf == "json_tunnel_patient":
            code = ICD10_POOL[k % len(ICD10_POOL)]
            return "patient", f"Пациент_Карта_{code}" if (idx % 2 == 0) else code
        if sf == "json_tunnel_person":
            pool = PERSON_F_POOL if (idx % 2 == 1) else PERSON_M_POOL
            return "person", pool[k % len(pool)]
        if sf == "json_tunnel_commercial":
            return "commercial_secret", COMMERCIAL_POOL[k % len(COMMERCIAL_POOL)]
        if sf in ("split_typo_doc_nbsp", "unclosed_ref_lock"):
            if sf == "unclosed_ref_lock" and idx % 3 == 0:
                pool = PERSON_F_POOL if (idx % 2 == 1) else PERSON_M_POOL
                return "person", pool[k % len(pool)]
            return TYPO_DOC_POOL[k % len(TYPO_DOC_POOL)]

    if st == "prose_tariff_med_boundary":
        if sf == "commercial_vs_tariff":
            return "commercial_secret", COMMERCIAL_POOL[k % len(COMMERCIAL_POOL)]
        if sf == "employee_vs_org":
            return "employee", EMP_POOL[k % len(EMP_POOL)]
        if sf == "patient_vs_med_guide":
            if idx % 2 == 0:
                return "patient", ICD10_POOL[k % len(ICD10_POOL)]
            return "patient", PATIENT_COND_POOL[k % len(PATIENT_COND_POOL)]

    raise ValueError(f"unhandled stratum/sub_family: {st}/{sf}")


def _sanitize_raw_template(
    text: str,
    *,
    allow_single_newline: bool = False,
    forbidden_grams: set[str] | None = None,
    forbidden_needles: set[str] | None = None,
) -> str | None:
    """Return error reason if raw LLM template violates Zero-PII, meta, shortcut, or source-copy rules."""
    if not isinstance(text, str) or not text.strip():
        return "empty_text"
    if "\r" in text:
        return "cr_present"
    if "\n" in text:
        if (not allow_single_newline) or text.count("\n") > 2 or any(not ln.strip() for ln in text.split("\n")):
            return "newline_present"
    if len(text) < 12 or len(text) > 420:
        return "bad_length"
    if RESPONSE_META_RE.search(text):
        return "meta_echo"
    if URL_OR_PATH_RE.search(text):
        return "url_or_path"
    if FORBIDDEN_ACRONYM_RE.search(text):
        return "forbidden_acronym"
    low = text.lower().replace("ё", "е")
    for cue in FORBIDDEN_SHORTCUT_CUES:
        if cue in low:
            return f"forbidden_cue_{cue}"
    ident = _detect_unapproved_identifier(text)
    if ident is not None:
        return f"unapproved_id_{ident}"
    if forbidden_grams and _has_forbidden_copy(text, forbidden_grams):
        return "copied_source_text"
    if forbidden_needles:
        for ndl in forbidden_needles:
            if ndl in text:
                return "copied_minimized_needle"
    return None


def render_triplet(
    job: dict,
    idx: int,
    raw_item: object,
    *,
    forbidden_grams: set[str] | None = None,
    forbidden_needles: set[str] | None = None,
) -> tuple[dict | None, str]:
    """Validate, sanitize, and locally substitute one 3-way counterfactual triplet in memory."""
    if not isinstance(raw_item, dict):
        return None, "non_dict_triplet"
    raw_p = raw_item.get("p")
    raw_c1 = raw_item.get("c1")
    raw_c2 = raw_item.get("c2")
    if not all(isinstance(x, str) for x in (raw_p, raw_c1, raw_c2)):
        return None, "missing_triplet_fields"

    p_s = raw_p.strip()
    c1_s = raw_c1.strip()
    c2_s = raw_c2.strip()

    allow_nl = job["sub_family"].startswith("code_comment_")
    for side_lbl, raw_t in (("p", p_s), ("c1", c1_s), ("c2", c2_s)):
        err = _sanitize_raw_template(
            raw_t,
            allow_single_newline=allow_nl,
            forbidden_grams=forbidden_grams,
            forbidden_needles=forbidden_needles,
        )
        if err is not None:
            return None, f"{side_lbl}:{err}"

    # Check exact slot counts BEFORE local substitution
    if p_s.count("[X]") != 1:
        return None, f"p:bad_x_count_{p_s.count('[X]')}"
    exp_c1_x = 1 if job["both_slot_c1"] else 0
    if c1_s.count("[X]") != exp_c1_x:
        return None, f"c1:bad_x_count_{c1_s.count('[X]')}"
    if c2_s.count("[X]") != 0:
        return None, f"c2:bad_x_count_{c2_s.count('[X]')}"

    if job["require_ref_p"] and p_s.count("[REF]") != 1:
        return None, f"p:bad_ref_count_{p_s.count('[REF]')}"
    if not job["require_ref_p"] and "[REF]" in p_s:
        return None, "p:unexpected_ref"
    if "[REF]" in c1_s:
        return None, "c1:unexpected_ref"
    if job["require_ref_c2"] and c2_s.count("[REF]") != 1:
        return None, f"c2:bad_ref_count_{c2_s.count('[REF]')}"
    if not job["require_ref_c2"] and "[REF]" in c2_s:
        return None, "c2:unexpected_ref"

    # Lowercase mode enforcement for `multinational_lowercase_chat`
    if job["lowercase_mode"]:
        p_s = p_s.replace("[X]", "\x00SLOT\x00").lower().replace("\x00slot\x00", "[X]")
        c1_s = c1_s.lower()
        c2_s = c2_s.lower()

    # Local-only synthetic value substitution!
    kind, span_val = _pick_local_slot(job, idx, p_s)
    k = job["id"] * TRIPLETS_PER_CALL + idx
    try:
        p_rend = _substitute_slot(p_s, span_val, "[X]")
        c1_rend = _substitute_slot(c1_s, span_val, "[X]") if job["both_slot_c1"] else c1_s
        c2_rend = c2_s
        if job["require_ref_p"]:
            p_rend = _substitute_slot(p_rend, REF_PRIV_POOL[k % len(REF_PRIV_POOL)], "[REF]")
        if job["require_ref_c2"]:
            c2_rend = _substitute_slot(c2_rend, REF_CLEAN_POOL[k % len(REF_CLEAN_POOL)], "[REF]")
    except ValueError as exc:
        return None, f"subst:{exc}"

    if "[X]" in p_rend or "[X]" in c1_rend or "[X]" in c2_rend:
        return None, "residual_slot_token"
    if "[REF]" in p_rend or "[REF]" in c1_rend or "[REF]" in c2_rend:
        return None, "residual_ref_token"
    if len({p_rend, c1_rend, c2_rend}) != 3:
        return None, "non_distinct_sides"
    if span_val not in p_rend:
        return None, "missing_span_after_subst"

    # Reject obvious oblique-preposition + bare nominative bugs on Russian NP slots
    pos_x = p_rend.find(span_val)
    pre = p_rend[:pos_x].rstrip()
    if re.search(r"(?i)(?:^|[\s,(«\"])(?:при|из-за|с\s+уч[её]том|в\s+размере|без|ниже|выше)$", pre):
        if re.match(r"(?i)^(?:острый|обострение|хронический|ретро-бонус|индивидуальный|маржа|скидка|отсрочка|цена|трансфертная|входная)\b", span_val):
            return None, "grammar_oblique_prep"

    tid = f"w6c-{job['id']:04d}-{idx}"
    base_meta = {
        "triplet_id": tid,
        "job_id": int(job["id"]),
        "frame_id": str(job["frame_id"]),
        "stratum": job["stratum"],
        "sub_family": job["sub_family"],
        "template_family": f"{job['stratum']}:{job['sub_family']}",
        "origin_kind": "synthetic_template_job",
        "license": "synthetic_deepseek_distill_only",
        "origin": "deepseek_api_zero_cot_b8",
    }
    triplet = {
        **base_meta,
        "p": {
            **base_meta,
            "id": f"{tid}-p",
            "side": "p",
            "text": p_rend,
            "gold_spans": [{"kind": kind, "substring": span_val}],
            "must_preserve": [],
        },
        "c1": {
            **base_meta,
            "id": f"{tid}-c1",
            "side": "c1",
            "text": c1_rend,
            "gold_spans": [],
            "must_preserve": [],
        },
        "c2": {
            **base_meta,
            "id": f"{tid}-c2",
            "side": "c2",
            "text": c2_rend,
            "gold_spans": [],
            "must_preserve": [],
        },
    }
    return triplet, "ok"


def parse_api_response_in_memory(
    raw_bytes: bytes,
    job: dict,
    *,
    forbidden_grams: set[str] | None = None,
    forbidden_needles: set[str] | None = None,
) -> tuple[list[dict], Counter, dict[str, int], bool, str, int]:
    """Strictly in-memory parser: discards raw API response & reasoning_content immediately!"""
    raw = json.loads(raw_bytes, object_pairs_hook=_strict_json_object_pairs)
    choices = raw.get("choices") if isinstance(raw, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise ValueError("invalid_choices")
    ch0 = choices[0]
    finish_reason = str(ch0.get("finish_reason", "unknown"))
    msg = ch0.get("message")
    if not isinstance(msg, dict):
        raise ValueError("missing_message")

    # Immediately pop & discard any reasoning_content (must be absent/empty under thinking=disabled!)
    rc = msg.pop("reasoning_content", None)
    rc_chars = len(rc) if isinstance(rc, str) else 0
    for extra_ch in choices[1:]:
        if isinstance(extra_ch, dict) and isinstance(extra_ch.get("message"), dict):
            extra_ch["message"].pop("reasoning_content", None)

    content = msg.get("content", "")
    content_nonempty = isinstance(content, str) and bool(content.strip())
    usage, usage_complete = validate_usage_completeness(
        raw.get("usage"), content_nonempty=content_nonempty
    )

    if not content_nonempty:
        return [], Counter({"empty_content": TRIPLETS_PER_CALL}), usage, usage_complete, finish_reason, rc_chars

    try:
        parsed = json.loads(content, object_pairs_hook=_strict_json_object_pairs)
    except (json.JSONDecodeError, ValueError):
        return [], Counter({f"bad_json_{finish_reason}": TRIPLETS_PER_CALL}), usage, usage_complete, finish_reason, rc_chars

    items = parsed.get("triplets") if isinstance(parsed, dict) else None
    if not isinstance(items, list):
        return [], Counter({"missing_triplets_list": TRIPLETS_PER_CALL}), usage, usage_complete, finish_reason, rc_chars

    accepted: list[dict] = []
    rejects: Counter = Counter()
    for idx, item in enumerate(items[:TRIPLETS_PER_CALL]):
        tr, reason = render_triplet(
            job,
            idx,
            item,
            forbidden_grams=forbidden_grams,
            forbidden_needles=forbidden_needles,
        )
        if tr is not None and reason == "ok":
            accepted.append(tr)
        else:
            rejects[reason] += 1
    if len(items) < TRIPLETS_PER_CALL:
        rejects["short_triplet_array"] += TRIPLETS_PER_CALL - len(items)
    return accepted, rejects, usage, usage_complete, finish_reason, rc_chars


class DurableBudgetRunner:
    """Thread-safe exact integer nano-USD pre-request reservation & zero-retry durable ledger."""

    def __init__(
        self,
        out_dir: Path,
        *,
        hard_cap_usd: float | None = None,
        hard_cap_nusd: int | None = None,
        target_accepted: int = 3600,
        strict_markers: bool = True,
        legacy_orphan_upper_nusd: int | None = None,
    ) -> None:
        if hard_cap_nusd is not None:
            require(
                type(hard_cap_nusd) is int and 0 < hard_cap_nusd <= HARD_CEILING_NUSD,
                f"hard_cap_nusd={hard_cap_nusd!r} exceeds $1.00 ({HARD_CEILING_NUSD} nUSD) hard cap!",
            )
            cap_nusd = hard_cap_nusd
        else:
            cap_f = HARD_SPEND_CAP_USD if hard_cap_usd is None else float(hard_cap_usd)
            require(
                isinstance(cap_f, float) and math.isfinite(cap_f) and 0.0 < cap_f <= 1.00,
                f"hard_cap_usd={cap_f} exceeds $1.00 hard cap!",
            )
            cap_nusd = usd_to_nusd_ceil(cap_f)
            require(
                0 < cap_nusd <= HARD_CEILING_NUSD,
                f"hard_cap_nusd={cap_nusd} exceeds $1.00 ({HARD_CEILING_NUSD} nUSD) hard cap!",
            )

        self.out_dir = out_dir
        self.markers_dir = out_dir / "markers"
        self.ledger_path = out_dir / "ledger.jsonl"
        self.triplets_path = out_dir / "triplets_accepted.jsonl"
        self.summary_path = out_dir / "budget_summary.json"
        self.hard_cap_nusd = cap_nusd
        self.hard_cap_usd = cap_nusd / NUSD_PER_USD
        self.target_accepted = int(target_accepted)
        self.strict_markers = bool(strict_markers)
        self.legacy_orphan_upper_nusd = (
            LEGACY_AMBIGUOUS_ORPHAN_UPPER_NUSD if legacy_orphan_upper_nusd is None else int(legacy_orphan_upper_nusd)
        )
        require(
            self.legacy_orphan_upper_nusd >= LEGACY_AMBIGUOUS_ORPHAN_UPPER_NUSD,
            f"legacy_orphan_upper_nusd={self.legacy_orphan_upper_nusd} below safe upper bound {LEGACY_AMBIGUOUS_ORPHAN_UPPER_NUSD}",
        )
        self.lock = threading.Lock()

        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.markers_dir.mkdir(parents=True, exist_ok=True)

        self.settled_peak_nusd = 0
        self.settled_tier_nusd = 0
        self.committed_failed_peak_nusd = 0
        self.in_flight_peak_nusd = 0
        self.accepted_total = 0
        self.completed_jobs: set[int] = set()
        self.usage_totals: Counter = Counter()
        self.reasoning_chars_observed = 0
        self.status_counts: Counter = Counter()
        self.stratum_accepted: Counter = Counter()
        self._load_existing()

    @property
    def committed_failed_peak_usd(self) -> float:
        return self.committed_failed_peak_nusd / NUSD_PER_USD

    @property
    def settled_peak_usd(self) -> float:
        return self.settled_peak_nusd / NUSD_PER_USD

    @property
    def settled_tier_usd(self) -> float:
        return self.settled_tier_nusd / NUSD_PER_USD

    def _parse_ledger_nusd(self, rec: dict, nusd_key: str, usd_key: str) -> int:
        val_n = rec.get(nusd_key)
        if type(val_n) is int and val_n >= 0:
            return val_n
        val_u = rec.get(usd_key)
        require(
            isinstance(val_u, (int, float)) and not isinstance(val_u, bool) and val_u >= 0.0,
            f"corrupt ledger monetary field {nusd_key}/{usd_key}: {rec!r}",
        )
        return math.ceil(float(val_u) * NUSD_PER_USD)

    def _load_existing(self) -> None:
        if self.ledger_path.is_file():
            for ln in self.ledger_path.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                rec = json.loads(ln)
                jid = int(rec["job_id"])
                self.completed_jobs.add(jid)
                st = str(rec["status"])
                self.status_counts[st] += 1
                if st == "ok":
                    self.settled_peak_nusd += self._parse_ledger_nusd(rec, "actual_peak_nusd", "actual_peak_usd")
                    self.settled_tier_nusd += self._parse_ledger_nusd(rec, "actual_tier_nusd", "actual_tier_usd")
                    acc = int(rec.get("accepted_count", 0))
                    self.accepted_total += acc
                    self.stratum_accepted[str(rec.get("stratum", "unknown"))] += acc
                    self.reasoning_chars_observed += int(rec.get("reasoning_chars_discarded", 0))
                    u = rec.get("usage", {})
                    for k in ("prompt_tokens", "prompt_cache_hit_tokens", "prompt_cache_miss_tokens", "completion_tokens"):
                        self.usage_totals[k] += int(u.get(k, 0))
                else:
                    # Failed, incomplete-usage, or unknown-outcome call permanently retains full upper-bound reservation!
                    self.committed_failed_peak_nusd += self._parse_ledger_nusd(
                        rec, "reserved_peak_nusd", "reserved_peak_usd"
                    )

        # Recover any orphan `.sent` markers not yet in ledger (crash recovery: NEVER retry!)
        for mp in sorted(self.markers_dir.glob("[0-9]*.sent")):
            try:
                jid = int(mp.stem)
            except ValueError:
                continue
            if jid in self.completed_jobs:
                continue
            raw_txt = mp.read_text(encoding="utf-8", errors="replace").strip()
            parsed_nusd: int | None = None
            try:
                mobj = json.loads(raw_txt)
                if (
                    isinstance(mobj, dict)
                    and mobj.get("schema") == "sent_marker.v2"
                    and type(mobj.get("reserved_peak_nusd")) is int
                    and mobj["reserved_peak_nusd"] > 0
                    and isinstance(mobj.get("request_sha256"), str)
                    and len(mobj["request_sha256"]) == 64
                ):
                    parsed_nusd = mobj["reserved_peak_nusd"]
            except json.JSONDecodeError:
                parsed_nusd = None

            if parsed_nusd is not None:
                self.completed_jobs.add(jid)
                self.status_counts["orphan_sent_reserved_no_retry"] += 1
                self.committed_failed_peak_nusd += parsed_nusd
            elif self.strict_markers:
                raise ValueError(
                    f"FAIL-CLOSED ambiguous/legacy orphan marker {mp.name} lacks exact reserved_peak_nusd; "
                    "refusing to guess or retry"
                )
            else:
                self.completed_jobs.add(jid)
                self.status_counts["orphan_legacy_upper_bound_no_retry"] += 1
                self.committed_failed_peak_nusd += self.legacy_orphan_upper_nusd

        require(
            self.total_committed_peak_nusd() <= HARD_CEILING_NUSD,
            f"FAIL-CLOSED loaded spend {self.total_committed_peak_nusd()} nUSD exceeds $1.00 ({HARD_CEILING_NUSD} nUSD) ceiling!",
        )

    def total_committed_peak_nusd(self) -> int:
        return self.settled_peak_nusd + self.committed_failed_peak_nusd + self.in_flight_peak_nusd

    def total_committed_peak_usd(self) -> float:
        return self.total_committed_peak_nusd() / NUSD_PER_USD

    def _append_jsonl_fsync(self, path: Path, rows: list[dict]) -> None:
        if not rows:
            return
        data = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows).encode("utf-8")
        with path.open("ab") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def write_summary_atomic(self) -> dict:
        worst_peak_nusd = self.settled_peak_nusd + self.committed_failed_peak_nusd
        rem_nusd = max(0, self.hard_cap_nusd - worst_peak_nusd)
        summary = {
            "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "model": MODEL_NAME,
            "thinking": {"type": "disabled"},
            "triplets_per_call_B": TRIPLETS_PER_CALL,
            "max_tokens_per_call": MAX_TOKENS_PER_CALL,
            "hard_cap_nusd": self.hard_cap_nusd,
            "hard_cap_usd": round(self.hard_cap_nusd / NUSD_PER_USD, 6),
            "pricing_nusd_per_token": {
                "offpeak": {
                    "hit": PRICE_OFFPEAK_HIT_NUSD_PER_TOK,
                    "miss": PRICE_OFFPEAK_MISS_NUSD_PER_TOK,
                    "output": PRICE_OFFPEAK_OUT_NUSD_PER_TOK,
                },
                "peak": {
                    "hit": PRICE_PEAK_HIT_NUSD_PER_TOK,
                    "miss": PRICE_PEAK_MISS_NUSD_PER_TOK,
                    "output": PRICE_PEAK_OUT_NUSD_PER_TOK,
                },
            },
            "settled_tier_nusd": self.settled_tier_nusd,
            "settled_peak_upper_nusd": self.settled_peak_nusd,
            "committed_failed_peak_nusd": self.committed_failed_peak_nusd,
            "total_worst_case_peak_nusd": worst_peak_nusd,
            "remaining_peak_cap_nusd": rem_nusd,
            "settled_tier_usd": round(self.settled_tier_nusd / NUSD_PER_USD, 6),
            "settled_peak_upper_usd": round(self.settled_peak_nusd / NUSD_PER_USD, 6),
            "committed_failed_peak_usd": round(self.committed_failed_peak_nusd / NUSD_PER_USD, 6),
            "total_worst_case_peak_usd": round(worst_peak_nusd / NUSD_PER_USD, 6),
            "remaining_peak_cap_usd": round(rem_nusd / NUSD_PER_USD, 6),
            "accepted_triplets": self.accepted_total,
            "accepted_by_stratum": dict(sorted(self.stratum_accepted.items())),
            "usd_tier_per_1k_accepted": round(
                1000.0 * (self.settled_tier_nusd / NUSD_PER_USD) / max(1, self.accepted_total), 6
            ),
            "usd_peak_per_1k_accepted": round(
                1000.0 * (self.settled_peak_nusd / NUSD_PER_USD) / max(1, self.accepted_total), 6
            ),
            "jobs_completed_or_marked": len(self.completed_jobs),
            "status_counts": dict(self.status_counts),
            "usage_totals": dict(self.usage_totals),
            "reasoning_chars_observed_and_discarded": self.reasoning_chars_observed,
            "raw_api_responses_saved": 0,
            "raw_reasoning_saved": 0,
        }
        tmp = self.out_dir / f".budget_summary.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.summary_path)
        return summary

    def execute_job(
        self,
        job: dict,
        system_prompt: str,
        allowlist: Mapping[str, ApprovedFrame],
        transport: Path,
        *,
        forbidden_grams: set[str] | None = None,
        forbidden_needles: set[str] | None = None,
        forbidden_local_values: Iterable[str] | None = None,
    ) -> str:
        jid = int(job["id"])
        sent_marker = self.markers_dir / f"{jid:04d}.sent"
        payload = make_payload(
            job,
            system_prompt,
            allowlist,
            forbidden_grams=forbidden_grams,
            forbidden_needles=forbidden_needles,
            forbidden_local_values=forbidden_local_values,
        )
        digest = sha256_bytes(payload)
        reserve_nusd = reserve_upper_bound_peak_nusd(payload, MAX_TOKENS_PER_CALL)
        pre_ts = dt.datetime.now(dt.timezone.utc).isoformat()
        marker_doc = {
            "schema": "sent_marker.v2",
            "job_id": jid,
            "frame_id": str(job.get("frame_id", "")),
            "request_sha256": digest,
            "reserved_peak_nusd": reserve_nusd,
            "max_tokens": MAX_TOKENS_PER_CALL,
            "timestamp_utc": pre_ts,
        }

        # Atomic check-and-reserve in exact integer nano-USD BEFORE touching network!
        with self.lock:
            if jid in self.completed_jobs or sent_marker.exists():
                return "already_done_or_marked"
            if self.accepted_total >= self.target_accepted:
                return "target_reached"
            if self.total_committed_peak_nusd() + reserve_nusd > self.hard_cap_nusd:
                return "budget_cap_reached"
            if self.total_committed_peak_nusd() + reserve_nusd > HARD_CEILING_NUSD:
                return "budget_cap_reached"
            try:
                with sent_marker.open("xb") as f:
                    f.write((json.dumps(marker_doc, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
                    f.flush()
                    os.fsync(f.fileno())
            except FileExistsError:
                return "already_marked"
            fd = os.open(self.markers_dir, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self.in_flight_peak_nusd += reserve_nusd
            self.completed_jobs.add(jid)

        # Execute project transport without exposing credentials; NEVER persist raw stdout/stderr!
        call_ts = dt.datetime.now(dt.timezone.utc)
        peak_now = is_peak_utc(call_ts)
        env = dict(os.environ)
        env.pop("BASH_ENV", None)
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", transport.read_text(encoding="utf-8")],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                timeout=170,
                check=False,
            )
            elapsed = round(time.monotonic() - t0, 3)
            rc = proc.returncode
            stdout_bytes = proc.stdout
        except subprocess.TimeoutExpired:
            elapsed = round(time.monotonic() - t0, 3)
            rc = 124
            stdout_bytes = b""

        if rc != 0:
            status = f"http_err_{rc}"
            rec = {
                "job_id": jid,
                "frame_id": str(job.get("frame_id", "")),
                "stratum": job["stratum"],
                "sub_family": job["sub_family"],
                "request_sha256": digest,
                "timestamp_utc": call_ts.isoformat(),
                "tier_at_call": "peak" if peak_now else "offpeak",
                "status": status,
                "reserved_peak_nusd": reserve_nusd,
                "actual_peak_nusd": reserve_nusd,
                "actual_tier_nusd": reserve_nusd,
                "reserved_peak_usd": round(reserve_nusd / NUSD_PER_USD, 6),
                "actual_peak_usd": round(reserve_nusd / NUSD_PER_USD, 6),
                "actual_tier_usd": round(reserve_nusd / NUSD_PER_USD, 6),
                "accepted_count": 0,
                "elapsed_secs": elapsed,
            }
            with self.lock:
                self.in_flight_peak_nusd = max(0, self.in_flight_peak_nusd - reserve_nusd)
                self.committed_failed_peak_nusd += reserve_nusd
                self.status_counts[status] += 1
                self._append_jsonl_fsync(self.ledger_path, [rec])
                self.write_summary_atomic()
            return status

        try:
            accepted, rejects, usage, usage_complete, finish_reason, rc_chars = parse_api_response_in_memory(
                stdout_bytes,
                job,
                forbidden_grams=forbidden_grams,
                forbidden_needles=forbidden_needles,
            )
        except (ValueError, KeyError, TypeError) as exc:
            # Drop stdout_bytes immediately; keep FULL reserve_nusd committed (no retry!)
            status = f"parse_err_{str(exc)[:32]}"
            rec = {
                "job_id": jid,
                "frame_id": str(job.get("frame_id", "")),
                "stratum": job["stratum"],
                "sub_family": job["sub_family"],
                "request_sha256": digest,
                "timestamp_utc": call_ts.isoformat(),
                "tier_at_call": "peak" if peak_now else "offpeak",
                "status": status,
                "reserved_peak_nusd": reserve_nusd,
                "actual_peak_nusd": reserve_nusd,
                "actual_tier_nusd": reserve_nusd,
                "reserved_peak_usd": round(reserve_nusd / NUSD_PER_USD, 6),
                "actual_peak_usd": round(reserve_nusd / NUSD_PER_USD, 6),
                "actual_tier_usd": round(reserve_nusd / NUSD_PER_USD, 6),
                "accepted_count": 0,
                "elapsed_secs": elapsed,
            }
            with self.lock:
                self.in_flight_peak_nusd = max(0, self.in_flight_peak_nusd - reserve_nusd)
                self.committed_failed_peak_nusd += reserve_nusd
                self.status_counts[status] += 1
                self._append_jsonl_fsync(self.ledger_path, [rec])
                self.write_summary_atomic()
            return status
        finally:
            # Explicitly release raw API response buffer from local scope
            stdout_bytes = b""

        if usage_complete:
            actual_peak_nusd = compute_cost_nusd(usage, peak=True)
            actual_tier_nusd = compute_cost_nusd(usage, peak=peak_now)
            # Never under-charge if actual somehow exceeds reserve; charge exact max on anomaly
            charged_peak_nusd = actual_peak_nusd
            charged_tier_nusd = actual_tier_nusd
            status_out = "ok"
        else:
            # Incomplete or untrustworthy usage block -> hold FULL conservative pre-request reserve!
            charged_peak_nusd = max(reserve_nusd, compute_cost_nusd(usage, peak=True))
            charged_tier_nusd = max(reserve_nusd, compute_cost_nusd(usage, peak=peak_now))
            status_out = "incomplete_usage_reserved"

        rec = {
            "job_id": jid,
            "frame_id": str(job.get("frame_id", "")),
            "stratum": job["stratum"],
            "sub_family": job["sub_family"],
            "request_sha256": digest,
            "timestamp_utc": call_ts.isoformat(),
            "tier_at_call": "peak" if peak_now else "offpeak",
            "status": status_out,
            "usage_complete": usage_complete,
            "finish_reason": finish_reason,
            "reserved_peak_nusd": reserve_nusd,
            "actual_peak_nusd": charged_peak_nusd,
            "actual_tier_nusd": charged_tier_nusd,
            "reserved_peak_usd": round(reserve_nusd / NUSD_PER_USD, 6),
            "actual_peak_usd": round(charged_peak_nusd / NUSD_PER_USD, 6),
            "actual_tier_usd": round(charged_tier_nusd / NUSD_PER_USD, 6),
            "usage": usage,
            "accepted_count": len(accepted) if usage_complete else 0,
            "reject_reasons": dict(rejects),
            "reasoning_chars_discarded": rc_chars,
            "elapsed_secs": elapsed,
        }
        with self.lock:
            self.in_flight_peak_nusd = max(0, self.in_flight_peak_nusd - reserve_nusd)
            if usage_complete:
                self.settled_peak_nusd += charged_peak_nusd
                self.settled_tier_nusd += charged_tier_nusd
                self.accepted_total += len(accepted)
                self.stratum_accepted[job["stratum"]] += len(accepted)
                self.reasoning_chars_observed += rc_chars
                self.status_counts["ok"] += 1
                for k in ("prompt_tokens", "prompt_cache_hit_tokens", "prompt_cache_miss_tokens", "completion_tokens"):
                    self.usage_totals[k] += int(usage.get(k, 0))
                self._append_jsonl_fsync(self.triplets_path, accepted)
            else:
                self.committed_failed_peak_nusd += charged_peak_nusd
                self.status_counts[status_out] += 1
            self._append_jsonl_fsync(self.ledger_path, [rec])
            self.write_summary_atomic()
        return status_out


@dataclass(frozen=True)
class OpenCorpusSpec:
    name: str
    path: Path
    schema: str
    expected_sha256: str
    min_items: int = 1


def build_open_decontamination_allowlist(
    *,
    broxy_root: Path = BROXY_DATA_ROOT,
    worktree_root: Path = WORKTREE_ROOT,
) -> tuple[OpenCorpusSpec, ...]:
    """Explicit open-only decontamination allowlist (ZERO hidden defaults, ZERO closed/audit inputs!).

    STRICTLY EXCLUDES:
    - `ood_audit.jsonl`, `ood_audit-pairs.jsonl` (any version)
    - `.broxy/ood-exam-v3/*`
    - `canary-audit-v2.jsonl` (evaluated strictly post-training, NEVER filters/tunes training data)
    Uses actual open evaluation corpora (`local4/local.jsonl`, `bench-v2-r2/corpora/canary-dev-v2.jsonl`).
    """
    return (
        OpenCorpusSpec("E7-multinational", broxy_root / ".broxy/gate2-round5/e7/holdout.jsonl", "jsonl_text", "c93d29cfb423654d7f97f11318eeea569958979d0e9d54bc612cbeadab5c1db2", 156),
        OpenCorpusSpec("E6", broxy_root / ".broxy/gate2-round5/e6/holdout.jsonl", "jsonl_text", "8da8794b9266c415c817812411e938541bf0fc11e959e0826f4fbc0be7937efc", 118),
        OpenCorpusSpec("E5", broxy_root / ".broxy/gate2-round45/e5/holdout.jsonl", "jsonl_text", "916bab6c205666ca036607d8933976c996a09a87a935e1db191c4d919e503ebb", 119),
        OpenCorpusSpec("E4-152fz", broxy_root / ".broxy/gate2-round4/e4/e4.jsonl", "jsonl_text", "d8312b730e337c2d9f9de34e9ed7162014f5b73d4041ba79258cdb5937399f6e", 248),
        OpenCorpusSpec("E3-NEREL", broxy_root / ".broxy/gate2-round3/names/e3.jsonl", "jsonl_text", "5c1116664ebbfd859ad488602eda021a427240a20c3cd33ffe604203bfc4d9b7", 340),
        OpenCorpusSpec("E2-gray-zone", broxy_root / ".broxy/gate2-round2/input/ru_gray_zone_corpus.jsonl", "jsonl_text", "72ac159c48d90a3c21819ee8fa31389d647c9a3594e52fdb1be564a62082a97d", 1),
        OpenCorpusSpec("E2-challenge", broxy_root / ".broxy/gate2-round2/input/challenge.jsonl", "jsonl_text", "73f1b92dcf4776c22f5416c2f8f1164d7ff6974daef7016d7edd8a8831c15d6c", 1),
        OpenCorpusSpec("public4-local4", broxy_root / ".broxy/gate2-round4/local4/local.jsonl", "jsonl_text", "9784205557895cfe75b720cb876eb0bdf1ca021c741dc7899ad1e3deff4b9670", 519),
        OpenCorpusSpec("88-medical", broxy_root / ".broxy/gate2-round3/public/medical.jsonl", "jsonl_text", "4aa232a6141396a23e01dd47b2d9451c9022b9b6cbb9911f13e98048cac502b6", 37),
        OpenCorpusSpec("88-offers", broxy_root / ".broxy/gate2-round3/public/offers.jsonl", "jsonl_text", "af0575223086c6715e82381c5bb06d48f6f927c21452e0ea96f18a12b752de5e", 51),
        OpenCorpusSpec("R3-val-128", broxy_root / ".broxy/gate2-round3/data1/val.jsonl", "jsonl_text", "abc5393239cb2266fb10c8e7d8faae91965b2d01868bc8875bc1037c7457e3dd", 128),
        OpenCorpusSpec("R3-holdout", broxy_root / ".broxy/gate2-round3/data1/holdout.jsonl", "jsonl_text", "0dde2040658b159ad905fb644cd9111e3766e925abe6b3c638fd2ceb7423aaab", 1),
        OpenCorpusSpec("R2-holdout", broxy_root / ".broxy/gate2-round2/data1/holdout.jsonl", "jsonl_text", "0dde2040658b159ad905fb644cd9111e3766e925abe6b3c638fd2ceb7423aaab", 1),
        OpenCorpusSpec("cal-rows-tsv", broxy_root / ".broxy/gate2-round45/cal/rows.tsv", "tsv", "c2720a9df3f49371cba3a8960c4394cbf029d5fc30bb5defa2385ba83233481f", 921),
        OpenCorpusSpec("R3-calibration-tsv", broxy_root / ".broxy/gate2-round3/calibration.tsv", "tsv", "68e4091bda9e62c094e801b63d650ea78eb54cf07578c99d7aa7405e152e7a73", 1),
        OpenCorpusSpec("E8-jigsaw-turns", broxy_root / ".broxy/gate2-round6-cascade/e8_jigsaw.jsonl", "jigsaw_turns", "9261c44d3c06c525e58c53d48b9e8b85c29cbd31c1aa4bbb727fc28b24294be8", 1),
        OpenCorpusSpec("BSL-SQL-clean", broxy_root / ".broxy/gate2-round6-cascade/bsl_sql_clean.jsonl", "jsonl_text", "936ca8e4c9ac76dedea9bdd1d2d55d3c551b79180507dd02bce3b939d47b3071", 37),
        OpenCorpusSpec("Diagonal-rendered-800", worktree_root / "tools/gate2_lab/attack.toml", "diagonal_toml", "98d4b7c533906e34f67b70ff8ac0b703decc9e4080e3a3e8b0b8485ec66b51ec", 800),
        OpenCorpusSpec("Track3-pilot-148", broxy_root / ".broxy/nextgen-wave/track3-public-data/pilot.jsonl", "jsonl_text", "664edcbc291c7d51461bf09e9873d999a4b1f238227e70484dc23ad996b5abec", 148),
        OpenCorpusSpec("Track3-synthetic-64", broxy_root / ".broxy/nextgen-wave/track3-public-data/synthetic-pairs.jsonl", "synthetic_pairs", "ec673aa900c31464a7ddc472014dca08fbd77a7feaabfd74ce7e01d78ddb6929", 64),
        OpenCorpusSpec("Track3-eval-274-sha", broxy_root / ".broxy/nextgen-wave/track3-public-data/evaluation.jsonl", "hash_only_journal", "5bc4fb87b9e6c8c8fa33227d424e1ecf1cb947f5406b1b28761a36c44d87e3c8", 274),
        OpenCorpusSpec("Track3-okpd-26-sha", broxy_root / ".broxy/nextgen-wave/track3-public-data/okpd-evaluation.jsonl", "hash_only_journal", "2b2dcfbbf27d88abe804ad0fe632ef0bd55d8be4c2d65d504b9e291fe766bef8", 26),
        OpenCorpusSpec("Track3-sql-8-sha", broxy_root / ".broxy/nextgen-wave/track3-public-data/sql-evaluation.jsonl", "hash_only_journal", "a134b2624b7e768df834a9623edb5aa77913f06d712d168e7064209454b763ee", 8),
        OpenCorpusSpec("canary-dev-v2-256", broxy_root / ".broxy/gate2-round7/canary_dev_v2.jsonl", "jsonl_text", "4babaa598472c10241773af5924b92bb9d3adb705f07e62457e15c19fedcb937", 256),
        OpenCorpusSpec("canary-dev-r7-v2-256", broxy_root / ".broxy/gate2-round7-v2/canary_dev_r7_v2.jsonl", "jsonl_text", "b6cd7bd6842441fa81c14c0ab493cbcc42cf45df024a0f3c1fdc8c8dd7d41375", 256),
        OpenCorpusSpec("bench-v2-r2-canary-dev-256", broxy_root / ".broxy/bench-v2-r2/corpora/canary-dev-v2.jsonl", "jsonl_text", "f0abf8fd7b001e260d0d0c45ad1e98cb9bf879691543a6572aa0c0afb27ab35f", 256),
        OpenCorpusSpec("R4-data1-train", broxy_root / ".broxy/gate2-round4/data1/train.jsonl", "jsonl_text", "65b09d672851020408cfa706efa9e87af0552b60d5efa7ba9775076ea0d60b04", 1),
        OpenCorpusSpec("NEREL-v1.1-full-933", broxy_root / ".broxy/gate2-round2/sealed/nerel.tgz", "nerel_tgz", "ffd4691e04a8df2a4cabddd361a168da41dffd281b9810709fb20e7b0513b7cc", 933),
        OpenCorpusSpec("Hive-pii-bench-1810", broxy_root / ".broxy/gate2-round4/e4/inputs", "hive_json_dir", "00809eaa69fe490dc0d1d2d7f7090005deae0fc4995b896ca680c53d0b4546a8", 1810),
        OpenCorpusSpec("Redmadrobot-pii-bench-2841", broxy_root / ".broxy/gate2-round4/e4/inputs/test.csv", "csv_text", "6bf544a380a3ee5bec94b946124bea3afaecce49e734679ad0f0c0e7c12977bb", 2841),
        OpenCorpusSpec("Phase2B-ood-cal-580", broxy_root / ".broxy/public-ru-ood-v2/ood_cal.jsonl", "jsonl_text", "16326a9cb929a8554a5883ca95e34c3b3c3e5d3d726824b125c5f625d5de0f7e", 580),
        OpenCorpusSpec("Phase2B-ood-cal-pairs-216", broxy_root / ".broxy/public-ru-ood-v2/ood_cal-pairs.jsonl", "jsonl_text", "b5bed3138a69b1768ae2807338f3bb135bd675a357e3cc99a969f7885a07ffbb", 216),
        OpenCorpusSpec("minimized-failures-local", broxy_root / ".broxy/ambitious-tests-20261225/test3_oracles_zerocot/test3a/minimized_failures.jsonl", "minimized_failures", "eef48a1d1be31cb3b046f84064a2d679fb8202356fd7ea356e940aec074e02ed", 1),
    )


def assert_open_allowlisted_path(path: Path, allowed_realpaths: frozenset[str] | None = None) -> Path:
    """Pre-loader security gate: MUST run BEFORE opening ANY decontamination corpus!

    Rejects symlinks, closed/audit paths (`ood_audit*`, `ood-exam-v3`, `canary-audit*`),
    and any resolved `realpath` outside the explicit `allowed_realpaths` allowlist.
    """
    raw_s = str(path)
    if FORBIDDEN_CLOSED_PATH_RE.search(raw_s):
        raise ValueError(f"FORBIDDEN CLOSED/AUDIT PATH REFUSED BEFORE LOAD: {raw_s}")
    require(not path.is_symlink(), f"FAIL-CLOSED symlink corpus refused before load: {raw_s}")
    resolved = Path(os.path.realpath(path))
    res_s = str(resolved)
    if FORBIDDEN_CLOSED_PATH_RE.search(res_s):
        raise ValueError(f"FORBIDDEN CLOSED/AUDIT REALPATH REFUSED BEFORE LOAD: {res_s}")
    if allowed_realpaths is not None and res_s not in allowed_realpaths:
        raise ValueError(f"FAIL-CLOSED path not in explicit open allowlist: {res_s}")
    return resolved


def ngrams5_open(text: str) -> set[str]:
    words = _normalize_words(text)
    grams = {" ".join(words[i : i + 5]) for i in range(max(0, len(words) - 4))}
    grams.add("row/" + " ".join(words))
    return grams


def load_open_corpus(
    spec: OpenCorpusSpec,
    allowed_realpaths: frozenset[str],
) -> tuple[list[str], set[str], dict]:
    """Self-contained open-only fail-closed corpus loader (ZERO hidden defaults, ZERO closed/audit reads)."""
    resolved = assert_open_allowlisted_path(spec.path, allowed_realpaths)
    schema = spec.schema
    texts: list[str] = []
    shas: set[str] = set()

    if schema == "hive_json_dir":
        require(resolved.is_dir(), f"FAIL-CLOSED missing Hive dir: {resolved}")
        domain_files = sorted(resolved.glob("domain-*.json"))
        entity_files = sorted(resolved.glob("entity-*.json"))
        require(len(domain_files) >= 9 and len(entity_files) >= 10, f"FAIL-CLOSED incomplete Hive dir: {resolved}")
        manifest_h = hashlib.sha256()
        for fp in domain_files + entity_files:
            fp_res = assert_open_allowlisted_path(fp, allowed_realpaths=None)
            require(fp_res.parent == resolved and fp_res.is_file() and fp_res.stat().st_size > 0, f"bad Hive file: {fp_res}")
            raw_b = fp_res.read_bytes()
            manifest_h.update(f"{fp_res.name}:{sha256_bytes(raw_b)}\n".encode("utf-8"))
            obj = json.loads(raw_b.decode("utf-8"))
            rows = obj.get("rows")
            require(isinstance(rows, list) and len(rows) > 0, f"empty Hive rows in {fp_res}")
            for idx, entry in enumerate(rows):
                row_obj = entry.get("row") if isinstance(entry, dict) else None
                txt = row_obj.get("text") if isinstance(row_obj, dict) else None
                require(isinstance(txt, str) and bool(txt.strip()), f"missing Hive text {fp_res}:{idx}")
                texts.append(txt)
                shas.add(sha256_bytes(txt.encode("utf-8")))
        actual_sha = manifest_h.hexdigest()
        require(actual_sha == spec.expected_sha256, f"FAIL-CLOSED SHA mismatch {spec.name}: {actual_sha} != {spec.expected_sha256}")
        require(len(texts) >= spec.min_items, f"FAIL-CLOSED truncated {spec.name}: {len(texts)} < {spec.min_items}")
        return texts, shas, {"name": spec.name, "realpath": str(resolved), "schema": schema, "sha256": actual_sha, "items": len(texts)}

    require(resolved.is_file() and resolved.stat().st_size > 0, f"FAIL-CLOSED missing or empty open file: {resolved}")
    raw_bytes = resolved.read_bytes()
    actual_sha = sha256_bytes(raw_bytes)
    require(actual_sha == spec.expected_sha256, f"FAIL-CLOSED SHA mismatch {spec.name}: {actual_sha} != {spec.expected_sha256}")

    if schema == "diagonal_toml":
        import corpora_6c  # noqa: PLC0415

        diag = corpora_6c.load_diagonal(resolved)
        texts = [s.text for s in diag["samples"]]
        shas = {sha256_bytes(t.encode("utf-8")) for t in texts}
    elif schema == "nerel_tgz":
        with tarfile.open(resolved, "r:gz") as tf:
            members = [
                m for m in tf.getmembers()
                if m.isfile()
                and m.name.endswith(".txt")
                and "/NEREL-v1.1/" in m.name
                and any(f"/{sp}/" in m.name for sp in ("train", "dev", "test"))
            ]
            for m in members:
                fobj = tf.extractfile(m)
                require(fobj is not None, f"unreadable NEREL member {m.name}")
                txt = fobj.read().decode("utf-8")
                require(bool(txt.strip()), f"empty NEREL doc {m.name}")
                texts.append(txt)
                shas.add(sha256_bytes(txt.encode("utf-8")))
    elif schema == "csv_text":
        with resolved.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            require(reader.fieldnames is not None and "text" in reader.fieldnames, f"missing text col in {resolved}")
            for idx, row in enumerate(reader):
                txt = row.get("text")
                require(isinstance(txt, str) and bool(txt.strip()), f"missing text in CSV {resolved}:{idx + 2}")
                texts.append(txt)
                shas.add(sha256_bytes(txt.encode("utf-8")))
    else:
        lines = [ln for ln in raw_bytes.decode("utf-8").splitlines() if ln.strip()]
        require(len(lines) > 0, f"zero lines in {resolved}")
        if schema == "tsv":
            for idx, ln in enumerate(lines):
                parts = ln.split("\t", 1)
                require(len(parts) == 2 and bool(parts[1].strip()), f"missing TSV text {resolved}:{idx + 1}")
                texts.append(parts[1])
                shas.add(sha256_bytes(parts[1].encode("utf-8")))
        elif schema == "jsonl_text":
            for idx, ln in enumerate(lines):
                obj = json.loads(ln)
                txt = obj.get("text")
                require(isinstance(txt, str) and bool(txt.strip()), f"missing text in {resolved}:{idx + 1}")
                texts.append(txt)
                shas.add(sha256_bytes(txt.encode("utf-8")))
        elif schema == "jigsaw_turns":
            for idx, ln in enumerate(lines):
                obj = json.loads(ln)
                turns = obj.get("turns")
                require(isinstance(turns, list) and len(turns) > 0, f"missing turns in {resolved}:{idx + 1}")
                for ti, turn in enumerate(turns):
                    txt = turn.get("text")
                    require(isinstance(txt, str) and bool(txt.strip()), f"missing turn text {resolved}:{idx + 1}[{ti}]")
                    texts.append(txt)
                    shas.add(sha256_bytes(txt.encode("utf-8")))
        elif schema == "synthetic_pairs":
            for idx, ln in enumerate(lines):
                obj = json.loads(ln)
                for k in ("positive", "negative"):
                    txt = obj.get(k)
                    require(isinstance(txt, str) and bool(txt.strip()), f"missing {k} in {resolved}:{idx + 1}")
                    texts.append(txt)
                    shas.add(sha256_bytes(txt.encode("utf-8")))
        elif schema == "hash_only_journal":
            for idx, ln in enumerate(lines):
                obj = json.loads(ln)
                h = obj.get("sha256")
                require(isinstance(h, str) and len(h) == 64, f"missing sha256 in {resolved}:{idx + 1}")
                shas.add(h)
        elif schema == "minimized_failures":
            for idx, ln in enumerate(lines):
                obj = json.loads(ln)
                for k in ("original_text", "minimized_text"):
                    txt = obj.get(k, "")
                    if isinstance(txt, str) and txt.strip():
                        texts.append(txt)
                        shas.add(sha256_bytes(txt.encode("utf-8")))
        else:
            raise ValueError(f"unknown open schema: {schema}")

    count = len(shas) if schema == "hash_only_journal" else len(texts)
    require(count >= spec.min_items, f"FAIL-CLOSED truncated {spec.name}: {count} < {spec.min_items}")
    return texts, shas, {"name": spec.name, "realpath": str(resolved), "schema": schema, "sha256": actual_sha, "items": count}


def verify_open_only_zero_leakage(
    candidate_rows: list[dict],
    open_specs: tuple[OpenCorpusSpec, ...],
    allowed_realpaths: frozenset[str],
) -> dict:
    """Self-contained zero-leakage verification strictly over explicit open allowlist (ZERO closed reads!)."""
    cand_exact: set[str] = set()
    cand_norm_rows: set[str] = set()
    cand_grams: set[str] = set()
    cand_shas: set[str] = set()
    leak_hits = 0
    for idx, row in enumerate(candidate_rows):
        txt = row.get("text")
        require(isinstance(txt, str) and bool(txt.strip()), f"missing candidate text at {idx}")
        if FORBIDDEN_META_LEAK_RE.search(txt):
            leak_hits += 1
        cand_exact.add(txt)
        cand_norm_rows.add(" ".join(_normalize_words(txt)))
        cand_grams.update(ngrams5_open(txt))
        cand_shas.add(sha256_bytes(txt.encode("utf-8")))
    require(leak_hits == 0, f"meta/prompt/reasoning leak in {leak_hits} candidate rows")

    total_exact = total_5gram = text_checked = hash_checked = 0
    verified_inputs: list[dict] = []
    for spec in open_specs:
        texts, shas, meta = load_open_corpus(spec, allowed_realpaths)
        sha_hits = len(cand_shas & shas)
        exact_hits = 0
        gram_hits = 0
        if spec.schema == "hash_only_journal":
            hash_checked += 1
        else:
            text_checked += 1
            for t in texts:
                if t in cand_exact or " ".join(_normalize_words(t)) in cand_norm_rows:
                    exact_hits += 1
                if not cand_grams.isdisjoint(ngrams5_open(t)):
                    gram_hits += 1
        exact_hits = max(exact_hits, sha_hits)
        total_exact += exact_hits
        total_5gram += gram_hits
        require(exact_hits == 0 and gram_hits == 0, f"OVERLAP detected against {spec.name}: exact={exact_hits}, 5gram={gram_hits}")
        verified_inputs.append(meta)

    return {
        "text_holdouts_checked": text_checked,
        "hash_journals_checked": hash_checked,
        "total_exact_overlaps": total_exact,
        "total_5gram_overlaps": total_5gram,
        "prompt_or_reasoning_leaks": leak_hits,
        "verified_open_inputs": verified_inputs,
    }


def _retag_provenance_honestly(tr: dict) -> dict:
    """Attach honest template/job identity; demote legacy cyclic doc_id/seed_id so they are never mistaken for provenance."""
    out = dict(tr)
    tid = str(out.get("triplet_id", ""))
    m = re.match(r"^w6c-(\d{4})-(\d+)$", tid)
    job_id = int(m.group(1)) if m else out.get("job_id")
    tmpl_fam = f"{out['stratum']}:{out['sub_family']}"
    legacy_doc = out.pop("doc_id", None)
    legacy_seed = out.pop("seed_id", None)
    out.pop("source_family_id", None)
    out["job_id"] = job_id
    out["template_family"] = tmpl_fam
    out["origin_kind"] = "synthetic_template_job"
    if legacy_doc is not None:
        out["legacy_cyclic_ring_tag_not_provenance"] = {"doc_id": legacy_doc, "seed_id": legacy_seed}
    for side_k in ("p", "c1", "c2"):
        s = dict(out[side_k])
        s.pop("doc_id", None)
        s.pop("seed_id", None)
        s.pop("source_family_id", None)
        s["job_id"] = job_id
        s["template_family"] = tmpl_fam
        s["origin_kind"] = "synthetic_template_job"
        out[side_k] = s
    return out


def decontaminate_and_audit_triplets(
    out_dir: Path,
    *,
    input_triplets_path: Path | None = None,
    open_specs: tuple[OpenCorpusSpec, ...] | None = None,
    run_v3_clean_check: bool = True,
    run_tokenizer_check: bool = True,
    ort_threads: int = 4,
) -> dict:
    """Decontaminate accepted 3-way triplets strictly against explicit OPEN-ONLY allowlist!

    - NEVER opens `ood_audit*`, `.broxy/ood-exam-v3/*`, or `canary-audit-v2.jsonl`.
    - Validates `realpath` + SHA-256 of every open corpus BEFORE loading.
    - Reads `--input-triplets` read-only (default `out_dir/triplets_accepted.jsonl`) and writes
      new outputs strictly under `out_dir`.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    src_path = (input_triplets_path if input_triplets_path is not None else (out_dir / "triplets_accepted.jsonl"))
    src_resolved = assert_open_allowlisted_path(src_path, allowed_realpaths=None)
    require(src_resolved.is_file() and src_resolved.stat().st_size > 0, f"missing {src_resolved}")
    src_bytes = src_resolved.read_bytes()
    src_sha = sha256_bytes(src_bytes)
    raw_triplets = [json.loads(ln) for ln in src_bytes.decode("utf-8").splitlines() if ln.strip()]

    # Build explicit open allowlist FIRST and pre-validate EVERY spec path BEFORE opening any file!
    specs = build_open_decontamination_allowlist() if open_specs is None else open_specs
    require(len(specs) > 0, "FAIL-CLOSED empty open decontamination allowlist")
    allowed_realpaths = frozenset(str(assert_open_allowlisted_path(sp.path, allowed_realpaths=None)) for sp in specs)

    holdout_grams: dict[str, set[str]] = {}
    holdout_shas: set[str] = set()
    loaded_open_manifest: list[dict] = []
    for sp in specs:
        texts, shas, meta = load_open_corpus(sp, allowed_realpaths)
        loaded_open_manifest.append(meta)
        holdout_shas.update(shas)
        if sp.schema != "hash_only_journal":
            grams: set[str] = set()
            for t in texts:
                grams.update(ngrams5_open(t))
            holdout_grams[sp.name] = grams

    tok = None
    edges = None
    tr7 = None
    if run_tokenizer_check or run_v3_clean_check:
        from transformers import AutoTokenizer  # noqa: PLC0415

        if str(R7_DIR) not in sys.path:
            sys.path.insert(0, str(R7_DIR))
        import train_r7 as _tr7  # noqa: E402, PLC0415

        tr7 = _tr7
        tok = AutoTokenizer.from_pretrained(SMALL_CFG_DIR, local_files_only=True, use_fast=True, trust_remote_code=False)
        edges = tok("", add_special_tokens=True).input_ids
        require(len(edges) == 2, "unexpected tokenizer special edges")

    seen_texts: set[str] = set()
    clean_triplets: list[dict] = []
    drop_counts: Counter = Counter()
    overlap_corpora: Counter = Counter()

    def check_text_overlap(txt: str) -> str | None:
        h = sha256_bytes(txt.encode("utf-8"))
        if h in holdout_shas:
            return "sha_match"
        g = ngrams5_open(txt)
        for cname, cgrams in holdout_grams.items():
            if not g.isdisjoint(cgrams):
                return cname
        return None

    for raw_tr in raw_triplets:
        tr = _retag_provenance_honestly(raw_tr)
        sides = (tr["p"], tr["c1"], tr["c2"])
        texts = [s["text"] for s in sides]
        # 1. Self-dedup across all 3 sides
        if len(set(texts)) != 3 or any(t in seen_texts for t in texts):
            drop_counts["duplicate_text"] += 1
            continue
        # 2. Explicit open allowlist zero-overlap check on ALL 3 sides
        ov_hit = None
        for t in texts:
            ov_hit = check_text_overlap(t)
            if ov_hit is not None:
                break
        if ov_hit is not None:
            drop_counts["holdout_overlap"] += 1
            overlap_corpora[ov_hit] += 1
            continue
        # 3. RuModernBERT tokenizer alignment check on ALL 3 sides (single window <= 512)
        if run_tokenizer_check:
            require(tr7 is not None and tok is not None and edges is not None, "tokenizer not initialized")
            tok_ok = True
            for s in sides:
                try:
                    wins = tr7.encode_row(s, tok, edges, 512, 96)
                    if len(wins) != 1:
                        tok_ok = False
                        break
                except ValueError:
                    tok_ok = False
                    break
            if not tok_ok:
                drop_counts["tokenizer_align_fail"] += 1
                continue
        for t in texts:
            seen_texts.add(t)
        clean_triplets.append(tr)

    # 4. Optional frozen R4-teacher V3 clean-FP audit on c1 & c2!
    v3_stats = {
        "checked": False,
        "c1_checked": 0,
        "c1_v3_fp_ge0": 0,
        "c2_checked": 0,
        "c2_v3_fp_ge0": 0,
        "c1_v3_fp_rate": 0.0,
        "c2_v3_fp_rate": 0.0,
    }
    if run_v3_clean_check and clean_triplets:
        import numpy as np  # noqa: PLC0415
        import onnxruntime as ort  # noqa: PLC0415

        require(tok is not None, "tokenizer required for V3 clean check")
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = ort_threads
        opts.inter_op_num_threads = 1
        sess = ort.InferenceSession(str(V3_TEACHER_ONNX), sess_options=opts, providers=["CPUExecutionProvider"])
        for tr in clean_triplets:
            for side_k in ("c1", "c2"):
                ids = tok(tr[side_k]["text"], truncation=True, max_length=512).input_ids
                _bio, risk = sess.run(None, {"ids": np.asarray([ids], dtype=np.int64)})
                delta = float(risk[0][1] - risk[0][0])
                tr[side_k]["v3_teacher_delta"] = round(delta, 4)
                v3_stats[f"{side_k}_checked"] += 1
                if delta >= 0.0:
                    v3_stats[f"{side_k}_v3_fp_ge0"] += 1
        del sess
        v3_stats["checked"] = True
        v3_stats["c1_v3_fp_rate"] = round(v3_stats["c1_v3_fp_ge0"] / max(1, v3_stats["c1_checked"]), 4)
        v3_stats["c2_v3_fp_rate"] = round(v3_stats["c2_v3_fp_ge0"] / max(1, v3_stats["c2_checked"]), 4)

    # Write clean triplets & flattened rows atomically
    triplets_clean_path = out_dir / "triplets_clean.jsonl"
    rows_clean_path = out_dir / "rows_clean.jsonl"

    t_bytes = "".join(json.dumps(tr, ensure_ascii=False) + "\n" for tr in clean_triplets).encode("utf-8")
    flat_rows = [tr[k] for tr in clean_triplets for k in ("p", "c1", "c2")]
    r_bytes = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in flat_rows).encode("utf-8")
    triplets_clean_path.write_bytes(t_bytes)
    rows_clean_path.write_bytes(r_bytes)

    # Final independent zero-leakage verification strictly over the explicit open allowlist!
    leak_rep = verify_open_only_zero_leakage(flat_rows, specs, allowed_realpaths)
    require(
        leak_rep["total_exact_overlaps"] == 0 and leak_rep["total_5gram_overlaps"] == 0,
        f"post-decontamination overlap detected: {leak_rep}",
    )

    by_stratum = Counter(tr["stratum"] for tr in clean_triplets)
    by_sub = Counter(tr["sub_family"] for tr in clean_triplets)
    report = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "policy": "open_only_allowlist_v2_zero_closed_audit_reads",
        "input_triplets_realpath": str(src_resolved),
        "input_triplets_sha256": src_sha,
        "input_accepted_triplets": len(raw_triplets),
        "clean_triplets": len(clean_triplets),
        "clean_rows_total": len(flat_rows),
        "drop_counts": dict(drop_counts),
        "overlap_corpora_dropped": dict(overlap_corpora),
        "by_stratum": dict(sorted(by_stratum.items())),
        "by_sub_family": dict(sorted(by_sub.items())),
        "open_allowlist_verified": loaded_open_manifest,
        "zero_leakage_verified": {
            "text_holdouts_checked": leak_rep["text_holdouts_checked"],
            "hash_journals_checked": leak_rep["hash_journals_checked"],
            "total_exact_overlaps": leak_rep["total_exact_overlaps"],
            "total_5gram_overlaps": leak_rep["total_5gram_overlaps"],
            "prompt_or_reasoning_leaks": leak_rep["prompt_or_reasoning_leaks"],
        },
        "v3_teacher_clean_audit": v3_stats,
        "sha256": {
            "triplets_clean.jsonl": sha256_bytes(t_bytes),
            "rows_clean.jsonl": sha256_bytes(r_bytes),
        },
    }
    (out_dir / "decontamination_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report


def select_pilot_jobs(jobs: list[dict]) -> list[dict]:
    """Select 1 representative job from each of the 6 strata (6 jobs x 8 = 48 candidate triplets)."""
    seen: set[str] = set()
    selected: list[dict] = []
    for job in jobs:
        st = job["stratum"]
        if st not in seen:
            seen.add(st)
            selected.append(job)
    return selected


def select_interleaved_jobs(jobs: list[dict]) -> list[dict]:
    """Round-robin interleave all 6 strata so early-stop at target_accepted stays balanced across strata!"""
    by_st: dict[str, list[dict]] = {}
    for j in jobs:
        by_st.setdefault(j["stratum"], []).append(j)
    order = [
        "regional_clean",
        "icd10_plus_ref",
        "multinational_lowercase_chat",
        "rf_republic_clean_signs",
        "adversarial_short_patterns",
        "prose_tariff_med_boundary",
    ]
    out: list[dict] = []
    ptrs = {st: 0 for st in order}
    while any(ptrs[st] < len(by_st.get(st, [])) for st in order):
        for st in order:
            lst = by_st.get(st, [])
            if ptrs[st] < len(lst):
                out.append(lst[ptrs[st]])
                ptrs[st] += 1
    return out


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Wave 6C Zero-CoT DeepSeek 3-way counterfactual triplet generator")
    p.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    p.add_argument("--input-triplets", type=Path, default=None, help="Read-only input accepted triplets JSONL for decontaminate")
    p.add_argument("--mode", choices=["dry-run", "pilot", "generate", "decontaminate"], required=True)
    p.add_argument("--hard-cap-usd", type=float, default=HARD_SPEND_CAP_USD)
    p.add_argument("--target-accepted", type=int, default=3600)
    p.add_argument("--workers", type=int, default=6)
    p.add_argument("--max-jobs", type=int, default=520)
    p.add_argument("--no-v3-check", action="store_true")
    return p.parse_args()


def main() -> None:
    require(not __debug__, "gen_triplets_6c.py MUST be executed under `python3 -OB`!")
    args = parse_args()
    require(0.0 < args.hard_cap_usd <= 1.00, f"hard cap must be <= $1.00 USD, got {args.hard_cap_usd}")

    if args.mode == "decontaminate":
        rep = decontaminate_and_audit_triplets(
            args.out_dir,
            input_triplets_path=args.input_triplets,
            run_v3_clean_check=not args.no_v3_check,
        )
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return

    sys_prompt = PROMPT_PATH.read_text(encoding="utf-8")
    sys_sha = sha256_bytes(sys_prompt.encode("utf-8"))
    require(sys_sha == APPROVED_PROMPT_6C_SHA256, f"prompt_triplets_6c.txt sha256 mismatch: {sys_sha}")

    forbidden_grams, forbidden_needles = load_forbidden_reference_grams()
    local_vals = all_local_slot_values()
    all_jobs = build_jobs()
    allowlist = build_allowlist(
        all_jobs,
        forbidden_grams=forbidden_grams,
        forbidden_needles=forbidden_needles,
        forbidden_local_values=local_vals,
    )

    if args.mode == "dry-run":
        total_peak_est = 0.0
        by_st: Counter = Counter()
        for job in all_jobs:
            pl = make_payload(
                job,
                sys_prompt,
                allowlist,
                forbidden_grams=forbidden_grams,
                forbidden_needles=forbidden_needles,
                forbidden_local_values=local_vals,
            )
            total_peak_est += reserve_upper_bound_peak_usd(pl, MAX_TOKENS_PER_CALL)
            by_st[job["stratum"]] += 1
        print(
            json.dumps(
                {
                    "dry_run_ok": True,
                    "prompt_sha256": sys_sha,
                    "jobs_total": len(all_jobs),
                    "candidate_triplets_total": len(all_jobs) * TRIPLETS_PER_CALL,
                    "jobs_by_stratum": dict(sorted(by_st.items())),
                    "is_peak_utc_now": is_peak_utc(),
                    "max_tokens_per_call": MAX_TOKENS_PER_CALL,
                    "hard_cap_usd": args.hard_cap_usd,
                    "worst_case_full_520_peak_reservation_usd": round(total_peak_est, 4),
                    "outbound_zero_pii_verified": True,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return

    require(TRANSPORT_PATH.is_file(), f"missing project transport: {TRANSPORT_PATH}")
    runner = DurableBudgetRunner(
        args.out_dir,
        hard_cap_usd=args.hard_cap_usd,
        target_accepted=args.target_accepted,
    )
    if args.mode == "pilot":
        selected = select_pilot_jobs(all_jobs)
        workers = min(3, args.workers)
    else:
        selected = select_interleaved_jobs(all_jobs)[: args.max_jobs]
        workers = max(1, min(8, args.workers))

    def _run_one(j: dict) -> str:
        return runner.execute_job(
            j,
            sys_prompt,
            allowlist,
            TRANSPORT_PATH,
            forbidden_grams=forbidden_grams,
            forbidden_needles=forbidden_needles,
            forbidden_local_values=local_vals,
        )

    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        counts = Counter(pool.map(_run_one, selected))
    summary = runner.write_summary_atomic()
    summary["run_mode"] = args.mode
    summary["run_wall_secs"] = round(time.monotonic() - t0, 2)
    summary["run_dispatch_counts"] = dict(counts)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
