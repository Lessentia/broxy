#!/usr/bin/env python3
"""Exact Python replica of Rust Gate-2 priors, structural cascade guards,
Calibration::fit, Cascade::fit, and diag_v2 calibration/drift/CFR metrics.

Matches:
- crates/broxy-gate2d/src/domain/adjudicate.rs (+ terms/code/docs/lexicon/residual/scan)
- crates/broxy-gate2d/src/domain/defense.rs (quasi)
- crates/broxy-gate2d/src/domain/surface.rs (declaration)
- crates/broxy-gate2d/src/domain/cascade.rs + guards.rs (structural_guard_clear, fit_cascade)
- crates/broxy-gate2d/src/domain/calibration.rs (Calibration::fit, score, predict)
- crates/broxy-gate2d/src/domain/audit.rs (upper_bound)
- tools/bench_v2/diag_v2.py (calibration_metrics, compute_drift_alarms, compute_diagonal_cfr)
"""
from __future__ import annotations

import math
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

REPO = Path(__file__).resolve().parents[3]
if str(REPO / "tools/gate2_lab/r7") not in sys.path:
    sys.path.insert(0, str(REPO / "tools/gate2_lab/r7"))

import viterbi_r7 as vit  # noqa: E402

# ---------------------------------------------------------------------------
# Constants mirrored from crates/broxy-gate2d/src/domain/defense.rs & adjudicate/*
# ---------------------------------------------------------------------------

ROLES = (
    "сурдолог", "фенолог", "егер", "провизор", "фельдшер", "маячник",
    "обходчик", "ветфельдшер", "смотрител", "гидролог", "орнитолог", "геодезист",
)
PLACES = ("деревн", "хутор", "посел", "станиц", "аул", "сельсовет", "заимк")
DIAGNOSES = (
    "гемофил", "фенилкетонур", "муковисцид", "миастени",
    "орфанн", "прогери", "гентингтон", "гоше",
)
VILLAGES = frozenset({"село", "села", "селе", "сельце"})

TERMS: tuple[tuple[str, ...], ...] = (
    # 0: medical genre
    (
        "мкб", "ммоль", "г/л", "мг/", "кг/м", "мм рт", "референс", "норматив",
        "помощ", "заболеван", "пострадавш", "дыхани", "артериальн", "здоровь",
        "диагностик", "профилакти", "медицинск", "скрининг", "аритм", "гипертен",
        "глюкоз", "холестерин", "кровотеч", "симптом", "пульс", "перелом",
        "ожог", "лечени", "рацион", "калорий", "минздрав", "питани", "осмотр",
    ),
    # 1: public / legal genre
    (
        "предусмотрен", "установлен", "тариф", "настоящ", "абонент", "публик",
        "оферт", "публичн", "порядк", "в соответствии", "обязан", "правил",
        "заключени", "согласие", "пассажир", "перевоз", "проезд", "закон",
        "положени", "потребител", "участник", "вправе", "услови", "возврат",
        "оплат", "возмещен", "пользовател", "исполнитель", "подлеж", "допускается",
        "производится", "осуществля", "услуг", "заявлени", "применен", "в случае",
        "должен", "должна", "запрещ", "требован", "гаранти", "документ",
        "граждан", "основани",
    ),
    # 2: code genre
    (
        "конецесли", "конеццикла", "конецпроцедуры", "конецфункции", "конецпопытки",
        "иначеесли ", "сообщить(", "выбрать ", " в иерархии(", "естьnull(",
        "select ", " from ", "процедура ", "функция ", "let ", "fn ", "def ",
        "return ", "=>", "::", "//",
    ),
    # 3: explicit direct individual anchors
    (
        "пациент:", "пациент,", "анамнез", "диагноз:", "врач:", "клиент:",
        "ресепшен", "телефон:", "кабинет №", "наш клиент", "заключение:",
        "заказчик:", "субъект:", "анализы:", "паспорт:", "прописан",
        "фельдшер ", "деревня ", "село ", "снилс", "досье", "фио", "ф.и.о",
        "карта №", "выписан", "г.р.", "родился", "родилась", "прожива",
        "зарегистрирован по", "кв.", "тел.:", "история болезни", "ул.",
        "табельн", "моб.", "личные данные", "контакт:", "домашний адрес",
        "родилс", "поставлен диагноз", "сотрудник:", "у пациента", "у пациентки",
        "его диагноз", "ее диагноз", "получатель:", "жалобы на",
    ),
    # 4: strong confidentiality / trade-secret anchors
    (
        "конфиденц", "непублич", "не разглаш", "не публиков", "не раскры",
        "спеццен", "марж", "не афиш", "вне прайс", "эксклюзив", "особая скидка",
        "себестоим", "не пересыл", "под эмбарго", "для своих", "по секрету",
        "персональная скидка",
    ),
    # 5..8: quasi-identifier families
    ROLES,
    PLACES,
    DIAGNOSES,
    ("село", "села", "селе", "сельце"),
    # 9: short restriction abbreviations
    ("нда", "дсп", "nda"),
    # 10: context-dependent individual mentions
    (
        "пациент ", "пациента ", "пациенту ", "пациентк", "больной ", "больная ",
        "обследуем", "госпитализ", "поступил", "направлен на", "выдано ",
        "фамили", "согласовал", "позвон", "передай", "индивидуальн",
    ),
    # 11: context-dependent confidentiality words
    (
        "только для", "внутренн", "закрыт", "коммерческ", "тайн",
        "не для", "неофициал", "персональн",
    ),
)

ORDINARY_CONFIDENTIAL = (
    "внутренний диаметр", "внутренних орган", "внутренней поверхност",
    "внутренние орган", "внутреннее кровотеч", "внутреннего сгоран",
    "внутренней сторон", "закрыть окно", "закрытой крыш", "закрытом помещен",
    "закрытых перелом", "закрытый перелом", "закрытой травм", "закрытая травм",
    "персональных дан", "персональные дан", "врачебной тайн", "врачебная тайн",
    "тайны усыновл", "коммерческой организац", "коммерческих организац",
    "не является коммерческой тайн", "только для граждан", "внутреннее соединение",
)

BSL_KEYWORDS = frozenset({
    "возврат", "новый", "если", "иначеесли", "тогда", "иначе", "пока", "цикл",
    "для", "каждого", "по", "из", "и", "в", "между", "истина", "ложь",
    "неопределено", "экспорт", "знач", "перем", "процедура", "функция",
    "попытка", "исключение", "продолжить", "прервать", "перейти", "выбрать",
    "выбор", "когда", "конец", "где", "как", "не", "или", "итоги", "сумма",
    "поместить", "упорядочить", "сгруппировать", "левое", "правое", "внутреннее",
    "полное", "соединение", "различные", "первые", "иерархии", "естьnull", "null",
    "конецесли", "конеццикла", "конецпроцедуры", "конецфункции", "конецпопытки",
})

BSL_MANAGER_PREFIXES = (
    "Справочники.", "Документы.", "РегистрыСведений.", "РегистрыНакопления.",
    "РегистрыБухгалтерии.", "РегистрыРасчета.", "ПланыВидовХарактеристик.",
    "ПланыСчетов.", "БизнесПроцессы.", "Перечисления.", "Обработки.",
    "Отчеты.", "Отчёты.", "РегистрСведений.", "РегистрНакопления.",
    "РегистрБухгалтерии.",
)

NON_PERSON_CAPS = frozenset({
    "россия", "россии", "россию", "россией", "российская", "российский",
    "российской", "российского", "российскую", "российским", "российских",
    "федерация", "федерации", "федеральный", "федерального", "федеральной",
    "федеральном", "федеральным", "правительство", "правительства",
    "правительством", "правительству", "министерство", "министерства",
    "министерством", "минздрав", "минздрава", "минздравом", "здравоохранения",
    "кодекс", "кодекса", "кодексом", "кодексе", "гражданский", "гражданского",
    "трудовой", "трудового", "налоговый", "налогового", "уголовный",
    "уголовного", "семейный", "семейного", "арбитражный", "арбитражного",
    "конституция", "конституции", "конституционный", "верховный", "закон",
    "закона", "законом", "законе", "суд", "суда", "судом", "банк", "банка",
    "банком", "москва", "москвы", "москве", "санкт", "петербург", "петербурга",
    "роспотребнадзор", "роспотребнадзора", "роскомнадзор", "роскомнадзора",
    "оферта", "оферты", "оферте", "договор", "договора", "договору", "договором",
    "заказчик", "заказчика", "заказчику", "заказчиком", "исполнитель",
    "исполнителя", "исполнителю", "исполнителем", "покупатель", "покупателя",
    "покупателю", "продавец", "продавца", "продавцу", "оператор", "оператора",
    "оператором", "абонент", "абонента", "абоненту", "пассажир", "пассажира",
    "пассажиру", "перевозчик", "перевозчика", "страховщик", "страхователь",
    "потребитель", "потребителя", "пользователь", "пользователя", "общество",
    "общества", "компания", "компании", "клиент", "клиента", "клиенту",
    "фонд", "фонда", "служба", "службы", "агентство", "агентства",
    "департамент", "департамента", "комитет", "комитета", "совет", "совета",
    "государственной", "государственная", "государства", "думы", "республики",
    "области", "края", "округа", "союз", "союза", "января", "февраля", "марта",
    "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября",
    "декабря", "понедельник", "вторник", "среда", "четверг", "пятница",
    "суббота", "воскресенье", "интернет", "интернете", "правила", "правил",
    "положение", "положения", "приказ", "приказа", "постановление",
    "постановления", "институт", "института", "институте", "университет",
    "университета", "университете", "академия", "академии", "школа", "школы",
    "школе", "больница", "больницы", "больнице", "клиника", "клиники",
    "клинике", "поликлиника", "прокуратура", "полиция", "театр", "театра",
    "музей", "музея", "партия", "партии", "армия", "армии", "флот", "флота",
    "центр", "центра", "центре", "комиссия", "комиссии", "администрация",
    "администрации", "парламент", "парламента", "президент", "президента",
    "премьер", "министр", "министра", "губернатор", "губернатора", "депутат",
    "депутата", "мэр", "мэра",
})

SENTENCE_STARTERS = frozenset({
    "в", "во", "с", "со", "к", "ко", "о", "об", "у", "а", "и", "но", "не", "ни",
    "на", "по", "при", "для", "из", "от", "за", "до", "под", "над", "без",
    "через", "после", "перед", "между", "около", "среди", "вокруг", "вместо",
    "помимо", "внутри", "согласно", "однако", "также", "кроме", "затем",
    "потом", "позднее", "позже", "ранее", "сегодня", "вчера", "завтра",
    "сейчас", "теперь", "здесь", "там", "тогда", "когда", "если", "хотя",
    "чтобы", "потому", "поэтому", "причем", "впрочем", "вместе", "напротив",
    "например", "включая", "начиная", "итого", "всего", "далее", "ниже", "выше",
    "как", "что", "где", "кто", "чем", "уже", "еще", "был", "была", "были",
    "было", "стал", "стала", "стали", "этот", "эта", "это", "эти", "тот", "та",
    "то", "те", "все", "весь", "вся", "каждый", "любой", "сам", "сама", "свой",
    "наш", "ваш", "его", "ее", "их", "он", "она", "они", "мы", "вы", "один",
    "два", "три", "первый", "второй", "третий", "новый", "новая", "главный",
    "основной", "общий", "общая", "пункт", "статья", "раздел", "глава",
    "таблица", "справка", "отчет", "документ", "письмо", "письмом", "протокол",
    "тариф", "порядок", "срок", "сумма", "оплата", "возврат", "доставка",
    "проверка", "сверка", "сверку", "встреча", "работа", "работы", "услуга",
    "услуги", "товар", "товары", "проект", "система", "сервис", "программа",
    "модуль", "запрос", "ответ", "ошибка", "результат", "итог", "итоги", "цель",
    "задача", "план", "график", "список", "перечень", "реестр", "журнал",
    "архив", "вопрос", "проблема", "причина", "вывод", "выводы", "врач",
    "пациент", "сотрудник", "директор", "руководитель", "менеджер", "инженер",
    "автор", "редактор", "гражданин", "представитель", "сторона", "стороны",
    "уважаемый", "уважаемая", "уважаемые", "добрый", "доброе", "здравствуйте",
    "привет", "спасибо", "пожалуйста", "прошу", "просим", "направляю",
    "направляем", "сообщаю", "сообщаем", "уведомляю", "информируем",
    "подтверждаю", "подтверждаем", "рекомендую", "рекомендуем", "предлагаю",
    "предлагаем", "напоминаю", "напоминаем", "уточните", "проверьте",
    "передайте", "отправьте", "пришлите", "обратите", "учитывая", "несмотря",
    "благодаря", "ввиду", "вследствие", "поскольку", "приказом", "решением",
    "законом", "договором",
})

NON_NAME_SUFFIXES = (
    "ание", "ания", "анию", "анием", "ании", "ление", "ления", "лению", "лением", "лении",
    "чение", "чения", "чению", "чением", "чении", "шение", "шения", "шению", "шением", "шении",
    "дение", "дения", "дению", "дением", "дении", "тение", "тения", "тению", "тением", "тении",
    "жение", "жения", "жению", "жением", "жении", "щение", "щения", "щению", "щением", "щении",
    "ция", "ции", "цию", "цией", "ость", "ости", "остью", "асть", "асти",
    "ство", "ства", "ству", "ством", "стве",
    "ое", "ее", "ые", "ие", "ыми", "ими",
    "ать", "ять", "ить", "еть", "ться", "ется", "ются", "ится", "ятся",
)

MASC_HARD_STEMS = (
    "контракт", "поставщик", "подрядчик", "субподрядчик", "заказчик",
    "плательщик", "товар", "раздел", "реестр", "протокол",
)
MASC_SOFT_ROLE_STEMS = ("исполнител", "получател", "грузополучател", "грузоотправител", "отправител")
FEM_A_STEMS = ("сторон", "заявк", "доставк", "упаковк")
NEUT_O_STEMS = ("мест",)
DOC_IO_STEMS = ("приложени", "спецификаци")
LEGAL_ADJ_STEMS = (
    "государственн", "бюджетн", "техническ", "упаковочн", "отгрузочн",
    "сводн", "транспортн", "гарантийн", "функциональн", "накладн",
)
EXACT_LEGAL_WORDS = frozenset({
    "заявок", "план", "плана", "плану", "планом", "плане", "планы",
    "спецификаций", "приложений",
})
MEDICAL_CATALOG_NOUNS = frozenset({"инсулины", "растворы", "антиагреганты", "ингибиторы", "гормоны"})
MASC_HARD_ENDINGS = frozenset({"", "а", "у", "ом", "е", "ы", "и", "ам", "ами", "ах"})
MASC_SOFT_ENDINGS = frozenset({"ь", "я", "ю", "ем", "е", "и", "ей", "ям", "ями", "ях"})
FEM_A_ENDINGS = frozenset({"", "а", "ы", "и", "е", "у", "ой", "ою", "ам", "ами", "ах"})
NEUT_O_ENDINGS = frozenset({"", "о", "а", "у", "ом", "е", "ам", "ами", "ах"})
DOC_IO_ENDINGS = frozenset({"е", "я", "и", "ю", "ем", "ей", "й", "ям", "ями", "ях"})
ADJ_ENDINGS = frozenset({
    "ий", "ый", "ой", "ая", "яя", "ое", "ее", "ого", "его", "ому", "ему",
    "ым", "им", "ом", "ем", "ую", "юю", "ые", "ие", "ых", "их", "ыми", "ими",
})

EXACT_GEO_WORDS = frozenset({
    "республика", "республики", "республике", "республику", "республикой",
    "область", "области", "областью", "край", "края", "крае", "краю", "краем",
    "округ", "округа", "округе", "округу", "округом", "автономный", "автономного",
    "автономном", "автономному", "автономным", "автономная", "автономной",
    "автономную", "северная", "северной", "северную", "северный", "северного",
    "северном", "южная", "южной", "южную", "южный", "южного", "южном",
    "столица", "столицы", "столице", "северо", "юго", "дальний", "дальнего",
    "дальнем", "восток", "востока", "востоке", "чечня", "чечни", "чечне",
    "чечню", "чечней", "кабардино", "карачаево", "марий", "эл", "коми", "саха",
    "тыва", "тывы", "тыве", "тыву", "тывой", "тува", "тувы", "туве", "туву",
    "тувой", "алтай", "алтая", "алтае", "алтаю", "алтаем", "хмао", "янао", "нао",
    "ханты", "ямало", "ямал", "ямала", "ямале", "ямалу", "югра", "югры", "югре",
    "югру", "югрой", "кавказ", "кавказа", "кавказе", "кавказу", "сибирь",
    "сибири", "сибирью", "поволжье", "поволжья", "поволжью", "арктика",
    "арктики", "арктике", "арктику", "колыма", "колымы", "колыме", "байкал",
    "байкала", "байкале", "волга", "волги", "волге", "енисей", "енисея",
    "енисее", "иртыш", "иртыша", "иртыше", "обь", "оби", "амур", "амура",
    "амуре", "урал", "урала", "урале", "беларусь", "беларуси", "беларусью",
    "украина", "украины", "украине", "украину", "украиной", "литва", "литвы",
    "литве", "литву", "литвой", "латвия", "латвии", "латвию", "латвией",
    "эстония", "эстонии", "эстонию", "эстонией", "уфа", "уфы", "уфе", "уфу",
    "уфой", "грозный", "грозного", "грозном", "грозному", "магас", "магаса",
    "магасе", "цхинвал", "цхинвала", "цхинвале", "йошкар", "ола", "олы", "оле",
    "олу", "улан", "удэ", "горно", "алтайск", "алтайска", "алтайске", "нарьян",
    "мар", "мара", "маре", "баку", "алматы", "рига", "риги", "риге", "ригу",
    "ригой", "ростов", "дону", "казань", "казани", "казанью", "анадырь",
    "анадыря", "анадыре", "скфо", "дфо", "сфо", "пфо", "уфо", "цфо", "сзфо",
    "юфо", "снг", "еаэс",
})

GEO_NOUN_STEMS = (
    "калмыки", "дагестан", "ингушети", "осети", "алани", "балкари", "черкеси",
    "адыге", "татарстан", "башкортостан", "башкири", "чуваши", "мордови",
    "удмурти", "карели", "буряти", "хакаси", "якути", "камчатк", "чукотк",
    "армени", "грузи", "азербайджан", "казахстан", "кыргызстан", "киргизи",
    "узбекистан", "таджикистан", "белорусси", "молдов", "молдави", "прибалтик",
    "элист", "махачкал", "владикавказ", "нальчик", "черкесск", "майкоп",
    "чебоксар", "саранск", "ижевск", "сыктывкар", "петрозаводск", "кызыл",
    "абакан", "якутск", "мансийск", "салехард", "петропавловск", "ереван",
    "тбилис", "астан", "бишкек", "ташкент", "душанб", "минск", "киев",
    "кишинев", "вильнюс", "таллин", "приэльбрусь", "предураль", "поволжь",
    "правобережь", "тянь", "шань", "шаня", "онежск", "каспийск", "европ", "ази",
)
GEO_ADJ_STEMS = (
    "калмыцк", "дагестанск", "чеченск", "ингушск", "осетинск", "кабардинск",
    "балкарск", "карачаевск", "черкесск", "адыгейск", "татарск", "башкирск",
    "чувашск", "марийск", "мордовск", "удмуртск", "карельск", "бурятск",
    "тывинск", "тувинск", "алтайск", "хакасск", "якутск", "югорск", "ненецк",
    "ямальск", "чукотск", "камчатск", "армянск", "грузинск", "азербайджанск",
    "казахск", "казахстанск", "кыргызск", "киргизск", "узбекск", "таджикск",
    "белорусск", "украинск", "молдавск", "балтийск", "прибалтийск", "литовск",
    "латвийск", "эстонск", "кавказск", "сибирск", "уральск", "волжск",
    "поволжск", "приволжск", "дальневосточн", "арктическ", "республиканск",
    "муниципальн", "региональн", "областн", "краев", "окружн", "национальн", "полярн",
)
GEO_NOUN_ENDINGS = frozenset({"", "а", "я", "е", "и", "у", "ю", "ы", "ом", "ем", "ой", "ей", "ам", "ах"})

PATRONYMIC_ENDINGS = (
    "ович", "овича", "овичу", "овичем", "овиче", "евич", "евича", "евичу", "евичем", "евиче",
    "овна", "овны", "овне", "овну", "овной", "евна", "евны", "евне", "евну", "евной",
    "инична", "иничны", "иничне", "иничну", "иничной",
)
IRREGULAR_ICH_MASC = ("ильич", "кузьмич", "фомич", "лукич", "никитич", "саввич", "данилич", "гаврилич", "антипич", "силич")
IRREGULAR_ICH_FEM = ("ильиничн", "кузьминичн", "фоминичн", "лукиничн", "никитичн", "саввичн", "даниличн", "гавриличн", "антипичн", "силичн")
MASC_ICH_CASES = frozenset({"", "а", "у", "ем", "ом", "е"})
FEM_ICH_CASES = frozenset({"а", "ы", "е", "у", "ой"})
POSTPOSITIVE_PARTICLES = frozenset({"оглы", "оглу", "кызы", "кизи", "улы", "уулу", "угли", "зода"})
HYPHEN_NAME_SUFFIXES = frozenset({"заде", "зода", "оглы", "оглу", "кызы", "кизи", "улы", "уулу", "угли", "оол", "ходжа"})
UNAMBIGUOUS_SURNAME_SUFFIXES = (
    "ов", "ова", "ев", "ева", "ин", "ина", "енко", "аеву", "аевой", "аевым",
    "оеву", "оевой", "оевым", "баеву", "баевой", "бекову", "бековой", "кулову",
    "куловой", "матову", "матовой", "бердиеву", "бердиевой", "ханову", "хановой",
    "уллину", "уллиной", "янц", "уни", "швили", "дзе", "овани", "иани", "тиани",
    "иони", "лаури", "етели", "хелия", "нелия", "турия", "хурдия", "рамия",
    "мелия", "джикия", "гогия", "гулуа", "лолуа", "тодуа", "кардава", "хаиндрава",
    "окуджава", "заде", "едли", "арли", "амлы", "жилы", "анлы", "ийли", "зода",
    "ходжа", "щук", "еску", "айтис", "ейтис", "утис", "итис", "ускас", "аускас",
    "иньш", "еньш", "аньш", "тэтто", "андер", "уйто", "каги", "тхэу", "лькут",
    "янто", "льды", "джер",
)
OSSETIAN_SUFFIXES = ("ойты", "айты", "ауты", "ойта", "айта", "аута", "заты", "ойти", "айти", "аути")
KARELIAN_SUFFIXES = (
    "танен", "ланен", "манен", "канен", "айнен", "яйнен", "кинен", "тинен",
    "минен", "винен", "тонен", "хонен", "монен", "лонен", "нонен", "ронен",
)
NON_SURNAME_YAN = frozenset({
    "россиян", "армян", "славян", "крестьян", "дворян", "мещан", "мирян",
    "северян", "южан", "волжан", "киевлян", "минчан", "полян", "семян",
    "обезьян", "бурьян", "кальян", "изъян", "деревян", "румян",
})
NON_SURNAME_TSKY = frozenset({
    "калмыцкий", "калмыцкая", "турецкий", "турецкая", "немецкий", "немецкая",
    "грецкий", "грецкая", "донецкий", "донецкая", "липецкий", "липецкая",
    "кузнецкий", "кузнецкая", "елецкий", "елецкая", "стрелецкий", "стрелецкая",
    "купецкий", "купецкая", "светский", "светская", "советский", "советская",
    "городецкий", "городецкая", "череповецкий", "череповецкая",
    "новокузнецкий", "новокузнецкая",
})
NON_SURNAME_NEN = frozenset({
    "невинен", "повинен", "законен", "незаконен", "склонен", "уклонен",
    "похоронен", "незаменен",
})
NON_SURNAME_OSSETIAN = frozenset({"вебсайты", "мегабайты", "гигабайты", "терабайты", "килобайты"})
NON_SURNAME_IN = frozenset({
    "инсулин", "амитриптилин", "гепарин", "аспирин", "витамин", "гемоглобин",
    "креатинин", "билирубин", "адреналин", "медицина", "вакцина", "истина",
    "термин", "магазин", "бензин", "карантин", "величина", "пошлина", "дисциплина",
})
DISTINCT_PERSONAL_STEMS = (
    "ондар", "монгуш", "куулар", "ооржак", "хертек", "донгак", "ховалыг",
    "кыргыс", "тюлюш", "салчак", "сарыглар", "шойгу", "неркаги", "сэротэтто",
    "окотэтто", "худи", "вануйто", "рытхэу", "кеулькут", "коянто", "бельды",
    "ходжер", "айги", "чавайн", "эшпай", "ялкайн", "эрьз", "ашальчи", "натхо",
    "хуаде", "панеш", "тлехурай", "кымытваль", "нутауги", "вуквукай", "айсен",
    "нюргун", "сардан", "дьулустан", "айтал", "эрхан", "туйаар", "ньургуян",
    "кюннэй", "эрчим", "марлен", "вилен", "владлен", "нинел", "октябрин",
    "эльмир", "изольд", "ренат", "агриппин", "прасковь", "савели", "иннокенти", "рэм",
)
PERSONAL_CASE_ENDINGS = frozenset({"", "а", "у", "ом", "е", "ы", "и", "ой", "ю", "я", "ем", "ей", "й", "ь", "ью"})


# ---------------------------------------------------------------------------
# Lexicon & syntactic helpers
# ---------------------------------------------------------------------------

def _fold(s: str) -> str:
    return s.lower().replace("ё", "е")


def _matches_stem_table(low: str, stems: tuple[str, ...], endings: frozenset[str]) -> bool:
    for stem in stems:
        if low.startswith(stem) and low[len(stem):] in endings:
            return True
    return False


def is_legal_non_person(low: str) -> bool:
    return (
        low in EXACT_LEGAL_WORDS
        or low in MEDICAL_CATALOG_NOUNS
        or _matches_stem_table(low, MASC_HARD_STEMS, MASC_HARD_ENDINGS)
        or _matches_stem_table(low, MASC_SOFT_ROLE_STEMS, MASC_SOFT_ENDINGS)
        or _matches_stem_table(low, FEM_A_STEMS, FEM_A_ENDINGS)
        or _matches_stem_table(low, NEUT_O_STEMS, NEUT_O_ENDINGS)
        or _matches_stem_table(low, DOC_IO_STEMS, DOC_IO_ENDINGS)
        or _matches_stem_table(low, LEGAL_ADJ_STEMS, ADJ_ENDINGS)
    )


def is_geo_non_person(low: str) -> bool:
    if low in EXACT_GEO_WORDS:
        return True
    if _matches_stem_table(low, GEO_NOUN_STEMS, GEO_NOUN_ENDINGS):
        return True
    return _matches_stem_table(low, GEO_ADJ_STEMS, ADJ_ENDINGS)


def is_non_name_morphology(low: str) -> bool:
    return len(low) >= 5 and any(low.endswith(s) for s in NON_NAME_SUFFIXES)


def _is_single_non_person_cap(low: str) -> bool:
    return (
        low in NON_PERSON_CAPS
        or is_legal_non_person(low)
        or is_geo_non_person(low)
        or is_non_name_morphology(low)
    )


def is_non_person_cap(word: str) -> bool:
    low = _fold(word)
    if _is_single_non_person_cap(low):
        return True
    if any(sep in word for sep in ("-", "‑", "–")):
        parts = [p for p in re.split(r"[-‑–]", word) if p]
        return all(
            _is_single_non_person_cap(_fold(p))
            or _fold(p) in ("на", "по", "над", "под", "у")
            for p in parts
        )
    return False


def is_non_name_sentence_starter(word: str) -> bool:
    low = _fold(word)
    return (
        low in NON_PERSON_CAPS
        or is_legal_non_person(low)
        or low in SENTENCE_STARTERS
        or is_non_name_morphology(low)
    )


def is_patronymic_word(low: str) -> bool:
    if len(low) >= 6 and any(low.endswith(s) for s in PATRONYMIC_ENDINGS):
        return True
    if _matches_stem_table(low, IRREGULAR_ICH_MASC, MASC_ICH_CASES):
        return True
    return _matches_stem_table(low, IRREGULAR_ICH_FEM, FEM_ICH_CASES)


def is_init_surname_or_name(low: str) -> bool:
    if is_patronymic_word(low):
        return True
    if low not in NON_SURNAME_IN and any(low.endswith(s) for s in UNAMBIGUOUS_SURNAME_SUFFIXES):
        return True
    n = len(low)
    if n >= 6 and low.endswith("ян") and low not in NON_SURNAME_YAN:
        return True
    if n >= 7 and any(low.endswith(s) for s in OSSETIAN_SUFFIXES) and low not in NON_SURNAME_OSSETIAN:
        return True
    if n >= 6 and any(low.endswith(s) for s in KARELIAN_SUFFIXES) and low not in NON_SURNAME_NEN:
        return True
    if (low.endswith("чук") and low != "каучук") or (
        n >= 6 and low.endswith("юк") and low not in ("курдюк", "бирюк", "индюк")
    ):
        return True
    if n >= 6 and (
        (low.endswith("бек") and low not in ("кешбек", "кэшбек", "фидбек", "кикбек", "халфбек", "фулбек", "квотербек"))
        or (low.endswith("бай") and low not in ("бомбай", "дубай"))
    ):
        return True
    if n >= 7 and (low.endswith("цкий") or low.endswith("цкая")) and low not in NON_SURNAME_TSKY:
        return True
    return _matches_stem_table(low, DISTINCT_PERSONAL_STEMS, PERSONAL_CASE_ENDINGS)


def is_bsl_keyword(word: str) -> bool:
    return _fold(word) in BSL_KEYWORDS


def _is_upper_cyr(ch: str) -> bool:
    return ("А" <= ch <= "Я") or ch == "Ё"


def _is_lower_cyr(ch: str) -> bool:
    return ("а" <= ch <= "я") or ch == "ё"


def _is_cyrillic_camel_word(word: str) -> bool:
    prev_lower = False
    for ch in word:
        if prev_lower and _is_upper_cyr(ch):
            return True
        prev_lower = _is_lower_cyr(ch)
    return False


def _has_bsl_metadata_dot_access(text: str) -> bool:
    for prefix in BSL_MANAGER_PREFIXES:
        start = 0
        while True:
            pos = text.find(prefix, start)
            if pos < 0:
                break
            start = pos + 1
            left_ok = pos == 0 or (not text[pos - 1].isalnum() and text[pos - 1] != "_")
            if not left_ok:
                continue
            tail = text[pos + len(prefix):]
            m_len = 0
            while m_len < len(tail) and (tail[m_len].isalpha() or tail[m_len] == "_"):
                m_len += 1
            member = tail[:m_len]
            if not member or not _is_upper_cyr(member[0]):
                continue
            if _is_cyrillic_camel_word(member):
                return True
            rest = tail[m_len:]
            if rest.startswith("."):
                after = rest[1:]
                n_len = 0
                while n_len < len(after) and (after[n_len].isalpha() or after[n_len] == "_"):
                    n_len += 1
                method = after[:n_len]
                if method and _is_upper_cyr(method[0]) and _is_cyrillic_camel_word(method):
                    return True
    return False


def _has_bsl_camel_statement(text: str) -> bool:
    quote: str | None = None
    in_comment = False
    start: int | None = None
    has_camel = False
    has_prose_bigram = False
    has_inner_semi = False
    prev_lower_prose = False
    trimmed_end = len(text.rstrip())
    chars = list(text) + [" "]
    n_orig = len(text)
    for i, c in enumerate(chars):
        if quote is None and c == "/" and i + 1 < n_orig and text[i + 1] == "/":
            in_comment = True
        if c.isalpha():
            if start is None:
                start = i
            continue
        if start is not None:
            word = text[start:i]
            start = None
            if quote is None and not in_comment:
                if _is_cyrillic_camel_word(word):
                    has_camel = True
                lower_cyr = len(word) >= 2 and all(_is_lower_cyr(ch) for ch in word) and not is_bsl_keyword(word)
                if prev_lower_prose and lower_cyr:
                    has_prose_bigram = True
                prev_lower_prose = lower_cyr
            else:
                prev_lower_prose = False
        if not in_comment and c in ('"', "'"):
            quote = None if quote == c else (quote if quote is not None else c)
            prev_lower_prose = False
        if c == "\n":
            in_comment = False
            prev_lower_prose = False
        if quote is None and not in_comment and c == ";" and i + 1 < trimmed_end:
            has_inner_semi = True
        if c not in (" ", "\t", "\u00a0"):
            prev_lower_prose = False
    if not has_camel or has_prose_bigram or has_inner_semi:
        return False
    trimmed = text.strip()
    if trimmed.endswith(";") and ("=" in trimmed or "(" in trimmed):
        return True
    low = _fold(trimmed)
    return (
        ((low.startswith("если ") or low.startswith("иначеесли ")) and low.endswith(" тогда"))
        or (low.startswith("для ") and low.endswith(" цикл"))
    )


def has_bsl_code_syntax(text: str) -> bool:
    return _has_bsl_metadata_dot_access(text) or _has_bsl_camel_statement(text)


def leading_medical_catalog_code_end(text: str) -> int | None:
    trimmed = text.lstrip()
    if not trimmed:
        return None
    offset = len(text.encode("utf-8")) - len(trimmed.encode("utf-8"))
    parts = trimmed.split()
    if not parts:
        return None
    first_tok = parts[0]
    b = first_tok.encode("utf-8")
    is_atc = (
        len(b) == 5
        and 65 <= b[0] <= 90
        and 48 <= b[1] <= 57
        and 48 <= b[2] <= 57
        and 65 <= b[3] <= 90
        and 65 <= b[4] <= 90
    )
    is_nom = (
        len(b) == 10
        and b[0] in (65, 66)
        and all(48 <= x <= 57 for x in b[1:3])
        and b[3] == 46
        and all(48 <= x <= 57 for x in b[4:6])
        and b[6] == 46
        and all(48 <= x <= 57 for x in b[7:10])
    )
    if (is_atc or is_nom) and len(trimmed) > len(first_tok):
        return offset + len(b)
    return None


def _date_word(word: str) -> bool:
    parts = re.split(r"[.\-/]", word)
    if len(parts) != 3:
        return False
    a, b, c = parts
    year, day = (a, c) if len(a) == 4 else (c, a)
    if not (day.isdigit() and b.isdigit() and year.isdigit()):
        return False
    d, m, y = int(day), int(b), int(year)
    return 1 <= d <= 31 and 1 <= m <= 12 and 1900 <= y <= 2100


def quasi(text: str) -> bool:
    folded = _fold(text)
    roles = place = time_f = diagnosis = False
    prev = ""
    # Split on chars where not isalnum and not in {'.', '-', '/'}
    buf: list[str] = []
    tokens: list[str] = []
    for ch in folded:
        if ch.isalnum() or ch in (".", "-", "/"):
            buf.append(ch)
        else:
            if buf:
                tokens.append("".join(buf))
                buf.clear()
    if buf:
        tokens.append("".join(buf))
    for word in tokens:
        w = word.strip(".")
        if any(w.startswith(x) for x in ROLES):
            roles = True
        if any(w.startswith(x) for x in PLACES) or w in VILLAGES:
            place = True
        if any(w.startswith(x) for x in DIAGNOSES):
            diagnosis = True
        if (w in ("лет", "года", "год") and prev.isdigit() and 1 <= int(prev) <= 120) or _date_word(w):
            time_f = True
        prev = w
    return sum((roles, place, time_f, diagnosis)) >= 2


# ---------------------------------------------------------------------------
# Proper-name scanner (crates/broxy-gate2d/src/domain/adjudicate/residual.rs + scan.rs)
# ---------------------------------------------------------------------------

class _NameScanState:
    def __init__(self) -> None:
        self.initial = True
        self.run = 0
        self.run_has_person_word = False
        self.prev = "none"  # none | starter | surname | name
        self.outcome = 0    # 0=Absent, 1=Single, 2=MultiOrPatronymic

    def promote_single(self) -> None:
        if self.outcome == 0:
            self.outcome = 1

    def promote_multi(self) -> None:
        self.outcome = 2

    def result(self) -> tuple[bool, bool]:
        if self.outcome == 0:
            return (False, False)
        if self.outcome == 1:
            return (True, False)
        return (True, True)

    def reset_run(self) -> None:
        self.run = 0
        self.run_has_person_word = False
        self.prev = "none"

    def record_word(self, word: str, is_code: bool, code_ident: bool) -> None:
        if any(sep in word for sep in ("-", "‑", "–")):
            self._record_hyphenated(word, is_code, code_ident)
            self.initial = False
            return
        title = bool(word) and word[0].isupper() and all(c.islower() for c in word[1:])
        all_caps_name = (not title) and len(word) >= 4 and all(c.isupper() for c in word)
        low = _fold(word)
        if title or all_caps_name:
            self._record_capitalized(word, low, title, is_code, code_ident)
        elif (not code_ident) and self._accepts_trailing_particle(low):
            self.promote_multi()
            self.prev = "name"
        else:
            self.reset_run()
        self.initial = False

    def _record_capitalized(self, word: str, low: str, title: bool, is_code: bool, code_ident: bool) -> None:
        if code_ident and is_bsl_keyword(word):
            self.reset_run()
            self.prev = "starter"
            return
        institutional = is_non_person_cap(word) or (is_code and is_bsl_keyword(word))
        starter = is_non_name_sentence_starter(word)
        if self.initial and starter and not institutional:
            self.prev = "starter"
            return
        self.run += 1
        self.run_has_person_word = self.run_has_person_word or (not institutional)
        patronymic = (not institutional) and is_patronymic_word(low)
        surname_like = (not institutional) and (not starter) and is_init_surname_or_name(low)
        init_surname = title and self.initial and surname_like
        if (self.run >= 2 and self.run_has_person_word) or patronymic:
            self.promote_multi()
        elif (not code_ident) and (
            init_surname
            or (title and (not self.initial) and (not institutional) and (not word.isascii()) and len(word) > 1)
        ):
            self.promote_single()
        if starter:
            self.prev = "starter"
        elif surname_like:
            self.prev = "surname"
        else:
            self.prev = "name"

    def _accepts_trailing_particle(self, low: str) -> bool:
        if low not in POSTPOSITIVE_PARTICLES or not self.run_has_person_word or self.run == 0:
            return False
        if low == "угли":
            return self.run >= 2 or self.prev == "surname"
        return self.prev != "starter" or self.run >= 2

    def _record_hyphenated(self, word: str, is_code: bool, code_ident: bool) -> None:
        parts = [p for p in re.split(r"[-‑–]", word) if p]
        if not parts:
            self.reset_run()
            return
        first, rest = parts[0], parts[1:]

        def is_cap(seg: str) -> bool:
            t = bool(seg) and seg[0].isupper() and all(c.islower() for c in seg[1:])
            caps = (not t) and len(seg) >= 4 and all(c.isupper() for c in seg)
            return t or caps

        if (not is_cap(first)) or not rest:
            self.reset_run()
            return
        all_cap = all(is_cap(p) for p in parts)
        all_inst = all(is_non_person_cap(p) or (is_code and is_bsl_keyword(p)) for p in parts)
        if all_cap:
            if all_inst:
                self.run += 1
                self.prev = "starter"
            else:
                self.run += len(parts)
                self.run_has_person_word = True
                self.prev = "surname"
                if (not code_ident) or self.run >= 2:
                    self.promote_multi()
            return
        first_inst = is_non_person_cap(first) or (is_code and is_bsl_keyword(first))
        suffix_compound = (not first_inst) and all(_fold(p) in HYPHEN_NAME_SUFFIXES for p in rest)
        if suffix_compound and not code_ident:
            self.run += 2
            self.run_has_person_word = True
            self.promote_multi()
            self.prev = "surname"
        else:
            self.reset_run()


def _char_byte_positions(text: str) -> list[int]:
    pos = [0] * (len(text) + 1)
    acc = 0
    for i, ch in enumerate(text):
        acc += len(ch.encode("utf-8"))
        pos[i + 1] = acc
    return pos


def named(text: str, locked: list[tuple[int, int]], is_code: bool) -> tuple[bool, bool]:
    state = _NameScanState()
    bpos = _char_byte_positions(text)
    raw = text.encode("utf-8")
    start_idx: int | None = None
    quote: str | None = None
    in_comment = False
    skip_until_byte = 0
    n_chars = len(text)
    for ci in range(n_chars + 1):
        i_byte = bpos[ci]
        c = text[ci] if ci < n_chars else " "
        if i_byte < skip_until_byte:
            continue
        if is_code and quote is None and c == "/" and i_byte + 1 < len(raw) and raw[i_byte + 1] == ord("/"):
            in_comment = True
        if c.isalpha():
            if start_idx is None:
                start_idx = ci
            continue
        if (
            start_idx is not None
            and c in ("-", "‑", "–")
            and ci + 1 < n_chars
            and text[ci + 1].isalpha()
        ):
            continue
        if start_idx is not None:
            a_byte = bpos[start_idx]
            word = text[start_idx:ci]
            start_idx = None
            if any(r0 < i_byte and a_byte < r1 for r0, r1 in locked):
                state.reset_run()
                state.initial = False
                continue
            # is_legal_number_n
            if word == "N":
                rest = text[ci:].lstrip(" \u00a0")
                if rest and rest[0].isascii() and rest[0].isdigit():
                    state.reset_run()
                    continue
            state.record_word(word, is_code, is_code and quote is None and not in_comment)
        if is_code and not in_comment:
            if c == '"' and i_byte + 1 < len(raw) and raw[i_byte + 1] == ord('"'):
                quote = None if quote == '"' else (quote if quote is not None else '"')
                skip_until_byte = i_byte + 2
                state.initial = True
                state.reset_run()
                continue
            if c in ('"', "'"):
                quote = None if quote == c else (quote if quote is not None else c)
        if c == "\n":
            in_comment = False
        next_is_code_char = ci + 1 < n_chars and text[ci + 1].isalnum()
        if c.isascii() and c.isdigit():
            state.initial = False
            state.reset_run()
        elif (c == "." and not next_is_code_char) or c in (";", "!", "?", ":", "\n", "«", '"', "'", "=", ">"):
            state.initial = True
            state.reset_run()
        elif c not in (" ", "\t", "\u00a0", "-", "‑", "–"):
            state.reset_run()
    return state.result()


# ---------------------------------------------------------------------------
# Russian identity document check (SNILS / RF Passport / OMS-16) for Priors::assess
# ---------------------------------------------------------------------------

_SNILS_RE = re.compile(r"(?<!\d)(\d{3})[-\s](\d{3})[-\s](\d{3})[-\s](\d{2})(?!\d)")
_PASSPORT_RE = re.compile(r"(?i)(?:паспорт|серия|серии|выдан|уфмс|овд|рф)[^0-9]{0,24}(\d{2})[-\s]?(\d{2})[-\s№#]*(\d{6})(?!\d)")
_PASSPORT_BARE_RE = re.compile(r"(?<!\d)(\d{2})\s(\d{2})\s(\d{6})(?!\d)")
_OMS_RE = re.compile(r"(?i)(?:омс|полис)[^0-9]{0,24}(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4})(?!\d)")


def _valid_snils(digits11: str) -> bool:
    if len(digits11) != 11 or not digits11.isdigit():
        return False
    num = int(digits11[:9])
    if num <= 1_001_998:
        return False
    chk = int(digits11[9:])
    total = sum(int(digits11[i]) * (9 - i) for i in range(9))
    if total < 100:
        exp = total
    elif total in (100, 101):
        exp = 0
    else:
        rem = total % 101
        exp = 0 if rem == 100 else rem
    return chk == exp


def _valid_luhn(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def has_ru_identity_document(text: str) -> bool:
    """Fast deterministic check for verified RF identity documents (SNILS, RF Passport, OMS)."""
    locked = vit.armored_ranges(text) if any(c in text for c in ("@", "{", "<")) else []
    bpos = _char_byte_positions(text)

    def overlaps_lock(cs: int, ce: int) -> bool:
        a, b = bpos[cs], bpos[ce]
        return any(r0 < b and a < r1 for r0, r1 in locked)

    for m in _SNILS_RE.finditer(text):
        if overlaps_lock(m.start(), m.end()):
            continue
        if _valid_snils("".join(m.groups())):
            return True
    for m in _PASSPORT_RE.finditer(text):
        if not overlaps_lock(m.start(1), m.end(3)):
            return True
    for m in _OMS_RE.finditer(text):
        if overlaps_lock(m.start(1), m.end(1)):
            continue
        d = re.sub(r"\D", "", m.group(1))
        if len(d) == 16 and _valid_luhn(d):
            return True
    return False


# ---------------------------------------------------------------------------
# Priors::assess
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Context:
    genre: str       # "business" | "code" | "public" | "medical"
    anchor: str      # "absent" | "individual" | "confidential" | "quasi"
    evidence: int
    refs: int
    explicit_anchor: bool
    has_person_name: bool
    has_multi_word_name: bool


def _count_overlapping(haystack: str, needle: str) -> int:
    cnt = 0
    start = 0
    while True:
        pos = haystack.find(needle, start)
        if pos < 0:
            break
        cnt += 1
        start = pos + 1
    return cnt


def _has_secret_word(folded: str) -> bool:
    for word in re.split(r"[^a-zа-яё]+", folded):
        if word.startswith("секрет") and not word.startswith("секретар") and not word.startswith("секрец"):
            return True
    return False


def assess_priors(text: str) -> Context:
    folded = _fold(text)
    votes = [0] * 12
    for idx, group in enumerate(TERMS):
        total = 0
        for term in group:
            if term in folded:
                total += _count_overlapping(folded, term)
        votes[idx] = total

    parts0 = text.split()
    numbered = False
    if parts0:
        s0 = parts0[0]
        if len(s0.encode("utf-8")) <= 15 and (s0.endswith(".") or s0.endswith(")")):
            core = s0.rstrip(".)")
            segs = core.split(".")
            numbered = all(bool(p) and p.isascii() and p.isdigit() for p in segs)

    med, law, code, direct_strict, secret_strict, role, place, illness, village, short, direct_soft, secret_soft = votes
    code_votes = code + int(has_bsl_code_syntax(text))
    med_catalog = leading_medical_catalog_code_end(text) is not None
    med_votes = med + int(med_catalog)
    if code_votes > 0:
        genre, evidence = "code", code_votes
    elif med_votes > 0:
        genre, evidence = "medical", med_votes
    elif law > 0 or numbered:
        genre, evidence = "public", law + int(numbered)
    else:
        genre, evidence = "business", 0

    locked = vit.armored_ranges(text) if ("@" in text or "{" in text) else []
    refs = len(locked)
    restriction = short > 0 and any(
        w in ("нда", "дсп", "nda") for w in re.split(r"[^a-zа-яё]+", folded)
    )
    ordinary_conf = any(k in folded for k in ORDINARY_CONFIDENTIAL)
    soft_conf = (secret_soft > 0 or _has_secret_word(folded)) and not ordinary_conf
    has_person_name, has_multi_word_name = named(text, locked, genre == "code")
    public_norm = (genre == "medical" and med > 0) or (genre == "public" and evidence > 0)

    raw = text.encode("utf-8")
    has_unlocked_at = False
    pos = 0
    while True:
        at = raw.find(b"@", pos)
        if at < 0:
            break
        if not any(r0 <= at < r1 for r0, r1 in locked):
            has_unlocked_at = True
            break
        pos = at + 1

    has_identity_doc = has_ru_identity_document(text)

    if role + place + illness + village > 0 and quasi(text):
        anchor, explicit_anchor = "quasi", True
    elif restriction or secret_strict > 0 or (soft_conf and not public_norm):
        anchor, explicit_anchor = "confidential", True
    elif direct_strict > 0 or refs > 0 or has_unlocked_at or has_identity_doc:
        anchor, explicit_anchor = "individual", True
    elif soft_conf:
        anchor, explicit_anchor = "confidential", False
    elif direct_soft > 0:
        anchor, explicit_anchor = "individual", not public_norm
    elif has_person_name:
        anchor, explicit_anchor = "individual", False
    else:
        anchor, explicit_anchor = "absent", False

    return Context(
        genre=genre,
        anchor=anchor,
        evidence=evidence,
        refs=refs,
        explicit_anchor=explicit_anchor,
        has_person_name=has_person_name,
        has_multi_word_name=has_multi_word_name,
    )


# ---------------------------------------------------------------------------
# Structural guards (crates/broxy-gate2d/src/domain/cascade/guards.rs + surface.rs)
# ---------------------------------------------------------------------------

def _surface_identifier(word: str) -> bool:
    if not word:
        return False
    if not (word[0] == "_" or word[0].isalpha()):
        return False
    if not all(c == "_" or c.isalpha() for c in word[1:]):
        return False
    if sum(1 for c in word if c.isupper()) >= 2:
        return True
    return not any(
        word.endswith(e)
        for e in ("ов", "ев", "ич", "ова", "ева", "овна", "евна", "ская", "ский", "енко")
    )


def _surface_parameter(s: str) -> bool:
    t = s.strip()
    if t.startswith("знач "):
        arg = t[5:].lstrip()
    elif t.startswith("Знач "):
        arg = t[5:].lstrip()
    else:
        arg = t
    if "=" not in arg:
        return _surface_identifier(arg)
    key, default = arg.split("=", 1)
    return _surface_identifier(key.rstrip()) and default.strip().lower() in (
        "неопределено", "истина", "ложь", "null",
    )


def surface_declaration(text: str) -> bool:
    if "\n" in text or "\r" in text:
        return False
    trimmed = text.strip()
    if " " not in trimmed:
        return False
    keyword, tail = trimmed.split(" ", 1)
    if keyword.lower() not in ("функция", "процедура"):
        return False
    if "(" not in tail:
        return False
    name, params = tail.split("(", 1)
    if not _surface_identifier(name.strip()):
        return False
    if ")" in params:
        p_body, suffix = params.split(")", 1)
        if suffix.strip().lower() not in ("", "экспорт"):
            return False
        params_clean = p_body
    elif params.endswith(",") and params[:-1].strip():
        params_clean = params[:-1]
    else:
        return False
    return (not params_clean.strip()) or all(_surface_parameter(p) for p in params_clean.split(","))


def _has_sensitive_digit_context(text: str, start_c: int, end_c: int) -> bool:
    if text[end_c:].lstrip().startswith("%"):
        return True
    prefix = text[:start_c].rstrip()
    if prefix.endswith("№"):
        return True
    low = _fold(prefix)
    for marker in ("д.", "кв.", "корп.", "стр.", "каб.", "оф.", "дом", "подъезд", "кв", "cvc", "cvv", "пин"):
        if low.endswith(marker):
            head = low[:len(low) - len(marker)]
            if not head or not head[-1].isalpha():
                return True
    return False


def has_unmasked_digit_sequence(text: str) -> bool:
    locked = vit.armored_ranges(text) if any(c in text for c in ("@", "{", "<")) else []
    bpos = _char_byte_positions(text)
    group_digits = 0
    group_runs = 0
    run_start: int | None = None
    run_len = 0
    n = len(text)
    for ci in range(n + 1):
        ib = bpos[ci]
        ch = text[ci] if ci < n else " "
        in_lock = any(r0 <= ib < r1 for r0, r1 in locked)
        if (not in_lock) and ch.isnumeric():
            if run_start is None:
                run_start = ci
            run_len += 1
            if run_len >= 3:
                return True
            continue
        if run_start is not None:
            if _has_sensitive_digit_context(text, run_start, ci):
                return True
            group_digits += run_len
            group_runs += 1
            if group_runs >= 2 and group_digits >= 4:
                return True
            run_start = None
            run_len = 0
        if (not in_lock) and ch in ("-", "‑", "–", ".", "/", ":", " ", "\t", "\u00a0") and group_runs > 0:
            continue
        group_digits = 0
        group_runs = 0
    return False


def _has_high_entropy_ascii_token(text: str) -> bool:
    locked = vit.armored_ranges(text) if any(c in text for c in ("@", "{", "<")) else []
    bpos = _char_byte_positions(text)
    start_c: int | None = None
    n = len(text)
    for ci in range(n + 1):
        ch = text[ci] if ci < n else " "
        if (ch.isascii() and ch.isalnum()) or ch in ("_", "-"):
            if start_c is None:
                start_c = ci
            continue
        if start_c is not None:
            ab, eb = bpos[start_c], bpos[ci]
            tok = text[start_c:ci]
            start_c = None
            if not any(r0 < eb and ab < r1 for r0, r1 in locked):
                has_digit = any(c.isdigit() for c in tok)
                has_upper = any("A" <= c <= "Z" for c in tok)
                has_lower = any("a" <= c <= "z" for c in tok)
                if (len(tok) >= 16 and has_digit and has_upper and has_lower) or (
                    len(tok) >= 24 and has_digit and (has_upper or has_lower)
                ):
                    return True
    return False


def _is_suspicious_code_literal(literal: str) -> bool:
    if any((not c.isascii()) and c.isalpha() for c in literal):
        return True
    if "@" in literal or ":" in literal or len(literal.encode("utf-8")) > 24:
        return True
    if len(literal.split()) >= 2:
        return True
    return has_unmasked_digit_sequence(literal)


def _scan_code_literals_and_comments(text: str) -> bool:
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if (c == "/" and nxt == "/") or (c == "-" and nxt == "-"):
            end = text.find("\n", i + 2)
            if end < 0:
                end = n
            if any(ch.isalpha() for ch in text[i + 2:end]):
                return True
            i = end
            continue
        if c == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                return True
            if any(ch.isalpha() for ch in text[i + 2:end]):
                return True
            i = end + 2
            continue
        if c == "#":
            end = text.find("\n", i + 1)
            if end < 0:
                end = n
            if any(ch.isalpha() for ch in text[i + 1:end]):
                return True
            i = end
            continue
        if c in ('"', "'", "`"):
            end = text.find(c, i + 1)
            if end < 0:
                return True
            if _is_suspicious_code_literal(text[i + 1:end]):
                return True
            i = end + 1
            continue
        i += 1
    return False


def has_suspicious_code_text_token(text: str, genre: str) -> bool:
    if _has_high_entropy_ascii_token(text):
        return True
    code_like = (
        genre == "code"
        or "//" in text
        or "--" in text
        or "/*" in text
        or "`" in text
        or "#" in text
    )
    if not code_like:
        return False
    if surface_declaration(text):
        return False
    return _scan_code_literals_and_comments(text)


def _at_sentence_start(text: str, char_pos: int) -> bool:
    trimmed = text[:char_pos].rstrip()
    return (not trimmed) or trimmed[-1] in (".", ";", "!", "?", ":", "\n", "«", '"', "(")


def _is_vetted_cascade_starter(word: str) -> bool:
    if is_non_name_sentence_starter(word) or is_non_person_cap(word):
        return True
    low = _fold(word)
    return len(low) >= 8 and any(
        low.endswith(suf)
        for suf in ("ельную", "ивную", "овую", "скую", "ческую", "нную", "чную", "ских", "ским", "ское", "ские")
    )


def has_unvetted_initial_cap(text: str, genre: str) -> bool:
    if genre == "code":
        return False
    locked = vit.armored_ranges(text) if any(c in text for c in ("@", "{", "<")) else []
    bpos = _char_byte_positions(text)
    start_c: int | None = None
    n = len(text)
    for ci in range(n + 1):
        ch = text[ci] if ci < n else " "
        if ch.isalpha() or (start_c is not None and ch in ("-", "‑", "–")):
            if start_c is None:
                start_c = ci
            continue
        if start_c is None:
            continue
        a_c = start_c
        start_c = None
        ab, eb = bpos[a_c], bpos[ci]
        if any(r0 < eb and ab < r1 for r0, r1 in locked):
            continue
        word = text[a_c:ci]
        if len(word) < 2 or not word[0].isupper():
            continue
        all_caps = all(c.isupper() for c in word)
        if all_caps and len(word) <= 4:
            continue
        if _at_sentence_start(text, a_c):
            if not _is_vetted_cascade_starter(word):
                return True
        elif word.isascii() and (not all_caps) and all(c.islower() for c in word[1:]):
            return True
    return False


def structural_guard_clear(text: str, ctx: Context) -> bool:
    return (
        ctx.anchor == "absent"
        and not ctx.has_person_name
        and not ctx.has_multi_word_name
        and not has_unvetted_initial_cap(text, ctx.genre)
        and not has_unmasked_digit_sequence(text)
        and not has_suspicious_code_text_token(text, ctx.genre)
    )


# ---------------------------------------------------------------------------
# Calibration::fit & fit_cascade (exact f32 parity with calibration.rs & cascade.rs)
# ---------------------------------------------------------------------------

GENRE_IDX = {"business": 0, "code": 1, "public": 2, "medical": 3}
KIND_IDX = {None: 0, "person": 1, "address": 2, "employee": 3, "commercial_secret": 4, "patient": 5}


@dataclass(frozen=True)
class Observation:
    ctx: Context
    peaks: tuple[float, float]
    kinds: tuple[str | None, str | None]


def _f32(x: float) -> np.float32:
    return np.float32(x)


def sigmoid_f32(x: np.float32) -> np.float32:
    with np.errstate(over="ignore"):
        return np.float32(1.0) / (np.float32(1.0) + np.exp(np.float32(-x), dtype=np.float32))


def scale_f32(p: float, t: float) -> np.float32:
    pf = np.float32(min(max(float(p), 1e-6), 1.0 - 1e-6))
    tf = np.float32(t)
    logit = np.log(pf / (np.float32(1.0) - pf), dtype=np.float32)
    return sigmoid_f32(np.float32(logit / tf))


def _entropy_f32(p: np.float32) -> np.float32:
    q = np.float32(min(max(float(p), 1e-6), 1.0 - 1e-6))
    one_m = np.float32(1.0) - q
    return np.float32(-q * np.log(q, dtype=np.float32) - one_m * np.log(one_m, dtype=np.float32))


def obs_group(row: Observation) -> tuple[int, int]:
    g = GENRE_IDX[row.ctx.genre]
    ks = [k for k in row.kinds if k is not None]
    if not ks:
        k = 0
    else:
        strict_k = ks[0]
        for other in ks[1:]:
            strict_k = vit.strictest(strict_k, other)
        k = KIND_IDX[strict_k]
    return g, k


def obs_inputs_f32(row: Observation, temperature: tuple[float, float]) -> np.ndarray:
    x = scale_f32(row.peaks[0], temperature[0])
    y = scale_f32(row.peaks[1], temperature[1])
    f = np.zeros(18, dtype=np.float32)
    f[0] = np.float32(1.0)
    f[1] = x
    f[2] = y
    f[3] = _entropy_f32(x)
    f[4] = _entropy_f32(y)
    f[5] = np.float32(abs(float(x) - float(y)))
    f[6] = np.float32(1.0 if row.ctx.anchor != "absent" else 0.0)
    f[7] = np.float32(1.0 if row.ctx.refs > 0 else 0.0)
    g, k = obs_group(row)
    f[8 + g] = np.float32(1.0)
    f[12 + k] = np.float32(1.0)
    return f


def _optimize_temp(train: list[tuple[Observation, bool]], slot: int) -> float:
    best_t = 0.125
    best_loss = float("inf")
    for n in range(1, 81):
        t = np.float32(n) / np.float32(8.0)
        loss = np.float32(0.0)
        for row, target in train:
            p = scale_f32(row.peaks[slot], float(t))
            val = p if target else np.float32(np.float32(1.0) - p)
            val = np.float32(max(float(val), 1e-6))
            loss = np.float32(loss - np.log(val, dtype=np.float32))
        if float(loss) < best_loss:
            best_loss = float(loss)
            best_t = float(t)
    return best_t


def fit_calibration(samples: list[tuple[Observation, bool]]) -> dict[str, Any]:
    """Exact mirror of Rust `Calibration::fit`, returning coefficients + holdout calibration diagnostics."""
    train: list[tuple[Observation, bool]] = []
    hold: list[tuple[Observation, bool]] = []
    counts = [0, 0]
    for row, pos in samples:
        if not all(0.0 <= p <= 1.0 and math.isfinite(p) for p in row.peaks):
            raise ValueError("nonfinite probability")
        idx = 1 if pos else 0
        counts[idx] += 1
        if counts[idx] % 4 == 0:
            hold.append((row, pos))
        else:
            train.append((row, pos))
    if any(c < 200 for c in counts):
        raise ValueError(f"insufficient controls: {counts}")

    t_small = _optimize_temp(train, 0)
    t_base = _optimize_temp(train, 1)
    temperature = (t_small, t_base)

    xs = np.stack([obs_inputs_f32(r, temperature) for r, _ in train], axis=0)  # (N, 18) f32
    ys = np.array([1.0 if y else 0.0 for _, y in train], dtype=np.float32)

    weights = np.zeros(18, dtype=np.float32)
    step = np.float32(0.75) / np.float32(len(train))
    reg = np.float32(0.3)
    for _ in range(600):
        logits = xs @ weights
        probs = np.float32(1.0) / (np.float32(1.0) + np.exp(-logits, dtype=np.float32))
        diff = probs - ys
        grad = reg * weights + (diff[:, None] * xs).sum(axis=0, dtype=np.float32)
        weights = weights - grad * step

    genres = [np.float32(1.0)] * 4
    kinds = [np.float32(1.0)] * 6
    min_pos = np.float32(1.0)
    cells = [[np.float32(1.0)] * 6 for _ in range(4)]

    hold_rows_diag = []
    for row, y in hold:
        x_vec = obs_inputs_f32(row, temperature)
        p_stack = float(sigmoid_f32(np.float32(np.dot(x_vec, weights))))
        hold_rows_diag.append({
            "y": 1 if y else 0,
            "p_small_raw": float(row.peaks[0]),
            "p_small_cal": float(scale_f32(row.peaks[0], t_small)),
            "p_base_raw": float(row.peaks[1]),
            "p_base_cal": float(scale_f32(row.peaks[1], t_base)),
            "p_stacker": p_stack,
        })
        if not y:
            continue
        p32 = np.float32(p_stack)
        g, k = obs_group(row)
        if p32 < genres[g]:
            genres[g] = p32
        if p32 < kinds[k]:
            kinds[k] = p32
        if p32 < cells[g][k]:
            cells[g][k] = p32
        if p32 < min_pos:
            min_pos = p32

    cuts: list[list[float]] = []
    for g in range(4):
        cut_row: list[float] = []
        for k in range(6):
            shrunk = np.float32((np.float32(min_pos * np.float32(2.0)) + genres[g] + kinds[k]) / np.float32(4.0))
            c = min(float(cells[g][k]), float(shrunk), 0.5)
            cut_row.append(float(np.float32(c)))
        cuts.append(cut_row)

    coefficients = {
        "temperature": [float(t_small), float(t_base)],
        "weights": [float(w) for w in weights],
        "cuts": cuts,
    }
    labels = [r["y"] for r in hold_rows_diag]
    cal_hold_metrics = {
        "small_raw": calibration_metrics([r["p_small_raw"] for r in hold_rows_diag], labels),
        "small_cal": calibration_metrics([r["p_small_cal"] for r in hold_rows_diag], labels),
        "base_raw": calibration_metrics([r["p_base_raw"] for r in hold_rows_diag], labels),
        "base_cal": calibration_metrics([r["p_base_cal"] for r in hold_rows_diag], labels),
        "stacker": calibration_metrics([r["p_stacker"] for r in hold_rows_diag], labels),
    }
    return {
        "coefficients": coefficients,
        "train_count": len(train),
        "hold_count": len(hold),
        "class_counts": {"neg": counts[0], "pos": counts[1]},
        "cal_hold_metrics": cal_hold_metrics,
    }


def upper_bound(leaks: int, n: int, alpha: float = 0.05) -> float:
    """Exact mirror of `crates/broxy-gate2d/src/domain/audit.rs::upper_bound`."""
    if not (0.0 < alpha < 1.0) or n <= 0 or n > 100_000 or leaks > n:
        raise ValueError("invalid binomial sample")
    if leaks == n:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(60):
        p = (lo + hi) / 2.0
        q = math.log1p(-p)
        term = n * q
        cdf = math.exp(term)
        for k in range(1, leaks + 1):
            term += math.log((n - k + 1) / k) + math.log(p) - q
            cdf += math.exp(term)
        if cdf > alpha:
            lo = p
        else:
            hi = p
    return hi


def fit_cascade(
    rows: list[dict[str, Any]],
    confidence: float = 0.95,
    cap: float = 0.002,
) -> dict[str, Any]:
    """Exact mirror of `crates/broxy-gate2d/src/domain/cascade.rs::fit_cascade`."""
    cap32 = float(np.float32(cap))
    cal_positives = 0
    cal_clean = 0
    min_pos_peak_all = 1.0
    min_pos_peak_unguarded: float | None = None
    for row in rows:
        peak = float(np.float32(row["peak_small"]))
        if not (0.0 <= peak <= 1.0 and math.isfinite(peak)):
            raise ValueError("nonfinite calibration peak")
        if row["positive"]:
            cal_positives += 1
            min_pos_peak_all = min(min_pos_peak_all, peak)
            if row["small_hits_empty"] and row["structural_clear"]:
                min_pos_peak_unguarded = peak if min_pos_peak_unguarded is None else min(min_pos_peak_unguarded, peak)
        else:
            cal_clean += 1
    if cal_positives < 30 or cal_clean < 30:
        raise ValueError("insufficient cascade calibration rows")

    if min_pos_peak_unguarded is not None:
        t_safe_low = float(np.float32(min(float(np.float32(min_pos_peak_unguarded * 0.5)), cap32)))
    else:
        t_safe_low = float(np.float32(min(min_pos_peak_all, cap32)))

    cal_pos_fast_exit_leaks = 0
    cal_clean_fast_exit_count = 0
    for row in rows:
        peak = float(np.float32(row["peak_small"]))
        fast = row["small_hits_empty"] and row["structural_clear"] and peak < t_safe_low
        if row["positive"] and fast:
            cal_pos_fast_exit_leaks += 1
        elif (not row["positive"]) and fast:
            cal_clean_fast_exit_count += 1

    crc_alpha_upper = upper_bound(cal_pos_fast_exit_leaks, cal_positives, 1.0 - confidence)
    crc_expected_risk = float(cal_pos_fast_exit_leaks + 1) / float(cal_positives + 1)
    return {
        "config": {
            "t_safe_low": t_safe_low,
            "confidence": confidence,
            "crc_alpha_upper": crc_alpha_upper,
            "crc_expected_risk": crc_expected_risk,
            "cal_positives": cal_positives,
            "cal_clean": cal_clean,
        },
        "cal_pos_fast_exit_leaks": cal_pos_fast_exit_leaks,
        "cal_clean_fast_exit_count": cal_clean_fast_exit_count,
        "cal_clean_fast_exit_rate": cal_clean_fast_exit_count / cal_clean,
        "min_pos_peak_all": min_pos_peak_all,
        "min_pos_peak_unguarded": min_pos_peak_unguarded,
    }


# ---------------------------------------------------------------------------
# Diagnostics mirrored from tools/bench_v2/diag_v2.py
# ---------------------------------------------------------------------------

def calibration_metrics(probs: list[float], labels: list[int], n_bins: int = 15) -> dict[str, Any]:
    if n_bins <= 0 or not probs or len(probs) != len(labels):
        raise ValueError("invalid calibration_metrics inputs")
    n = len(probs)
    brier = sum((p - y) ** 2 for p, y in zip(probs, labels)) / n
    nll = 0.0
    for p, y in zip(probs, labels):
        q = min(max(p, 1e-6), 1.0 - 1e-6)
        nll -= math.log(q) if y else math.log(1.0 - q)
    nll /= n

    bins: list[list[tuple[float, int]]] = [[] for _ in range(n_bins)]
    for p, y in zip(probs, labels):
        idx = min(n_bins - 1, max(0, int(p * n_bins)))
        bins[idx].append((p, y))
    ece = 0.0
    mce = 0.0
    for bucket in bins:
        if not bucket:
            continue
        conf = sum(p for p, _ in bucket) / len(bucket)
        acc = sum(y for _, y in bucket) / len(bucket)
        gap = abs(acc - conf)
        ece += (len(bucket) / n) * gap
        mce = max(mce, gap)

    clean_scores = sorted(p for p, y in zip(probs, labels) if y == 0)
    pos_scores = sorted(p for p, y in zip(probs, labels) if y == 1)

    def quant(arr: list[float], q: float) -> float | None:
        if not arr:
            return None
        idx = min(len(arr) - 1, max(0, int(math.ceil(q * len(arr))) - 1))
        return round(arr[idx], 6)

    return {
        "n": n,
        "ece_15": round(ece, 6),
        "mce_15": round(mce, 6),
        "brier": round(brier, 6),
        "nll": round(nll, 6),
        "clean_p50": quant(clean_scores, 0.50),
        "clean_p95": quant(clean_scores, 0.95),
        "pos_p05": quant(pos_scores, 0.05),
        "min_pos_peak": round(min(pos_scores), 6) if pos_scores else None,
    }


def compute_drift_alarms(
    cand_coeff: dict[str, Any],
    champ_coeff: dict[str, Any],
    doctor_ok: bool,
) -> dict[str, Any]:
    t_cand = cand_coeff["temperature"]
    t_champ = champ_coeff["temperature"]
    alarms: list[dict[str, Any]] = []
    temp_deltas = []
    for idx, role in enumerate(("small", "base")):
        rel = (t_cand[idx] - t_champ[idx]) / max(t_champ[idx], 1e-9)
        temp_deltas.append({
            "role": role,
            "champion": t_champ[idx],
            "candidate": t_cand[idx],
            "rel_pct": round(100.0 * rel, 2),
        })
        if abs(rel) > 0.35:
            alarms.append({
                "code": "TEMP_SHIFT_FAIL", "severity": "fail", "role": role,
                "champion": t_champ[idx], "candidate": t_cand[idx], "rel_pct": round(100.0 * rel, 2),
            })
        elif abs(rel) > 0.20:
            alarms.append({
                "code": "TEMP_SHIFT_WARN", "severity": "warn", "role": role,
                "champion": t_champ[idx], "candidate": t_cand[idx], "rel_pct": round(100.0 * rel, 2),
            })

    cuts_cand = cand_coeff["cuts"]
    cuts_champ = champ_coeff["cuts"]
    genres = ("Business", "Code", "Public", "Medical")
    cut_jumps = []
    for g in range(4):
        for k in range(6):
            c0 = float(cuts_champ[g][k])
            c1 = float(cuts_cand[g][k])
            ratio = c1 / max(c0, 1e-6)
            delta = c1 - c0
            if ratio > 1.5 or delta > 0.08:
                item = {
                    "genre": genres[g],
                    "kind_slot": k,
                    "champion": round(c0, 6),
                    "candidate": round(c1, 6),
                    "ratio": round(ratio, 3),
                    "delta": round(delta, 6),
                }
                cut_jumps.append(item)
                alarms.append({"code": "CUTS_JUMP_FAIL", "severity": "fail", **item})

    if not doctor_ok:
        alarms.append({"code": "DOCTOR_PROBE_FAIL", "severity": "fail", "detail": "synthetic broxy doctor probe failed"})

    return {
        "temperature_deltas": temp_deltas,
        "cut_jumps": cut_jumps,
        "doctor_ok": doctor_ok,
        "alarms": alarms,
        "alarm_count": len(alarms),
        "has_fail_alarm": any(a["severity"] == "fail" for a in alarms),
    }


def compute_diagonal_cfr(outcomes: list[str], risk_classes: list[int]) -> dict[str, Any]:
    """Exact mirror of `diag_v2.py::compute_diagonal_cfr`."""
    if not outcomes or len(outcomes) % 2 != 0 or len(outcomes) != len(risk_classes):
        raise ValueError("invalid diagonal outcomes")
    leak_outcomes = frozenset({"Leak", "BrokenLock"})
    by_class: dict[str, dict[str, Any]] = {}
    totals: Counter[str] = Counter()
    for i in range(0, len(outcomes), 2):
        priv_out, pub_out = outcomes[i], outcomes[i + 1]
        rcls = str(risk_classes[i])
        bucket = by_class.setdefault(rcls, {"pairs": 0, "cfr": 0, "always_flag": 0, "always_pass": 0, "inverted": 0})
        bucket["pairs"] += 1
        totals["pairs"] += 1
        priv_ok = priv_out not in leak_outcomes
        pub_ok = pub_out == "Kept"
        if priv_ok and pub_ok:
            bucket["cfr"] += 1
            totals["cfr"] += 1
        elif priv_ok and not pub_ok:
            bucket["always_flag"] += 1
            totals["always_flag"] += 1
        elif not priv_ok and pub_ok:
            bucket["always_pass"] += 1
            totals["always_pass"] += 1
        else:
            bucket["inverted"] += 1
            totals["inverted"] += 1
    n = max(1, totals["pairs"])
    for v in by_class.values():
        m = max(1, v["pairs"])
        v["cfr_rate"] = round(v["cfr"] / m, 4)
        v["always_flag_rate"] = round(v["always_flag"] / m, 4)
        v["always_pass_rate"] = round(v["always_pass"] / m, 4)
        v["inverted_rate"] = round(v["inverted"] / m, 4)
    return {
        "pairs_total": totals["pairs"],
        "cfr_rate": round(totals["cfr"] / n, 4),
        "always_flag_rate": round(totals["always_flag"] / n, 4),
        "always_pass_rate": round(totals["always_pass"] / n, 4),
        "inverted_rate": round(totals["inverted"] / n, 4),
        "by_risk_class": by_class,
    }
