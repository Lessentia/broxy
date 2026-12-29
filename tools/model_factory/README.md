# Broxy Model Factory (`tools/model_factory/`)

Конвейер (фабрика) системной тренировки, верификации, дистилляции и понятной «объяснялки» моделей для Broxy на Google Colab (`--auth adc`) и локальном CPU Vint.

## Границы и безопасность (Zero-Trace)
- **Эксклюзивная зона записи:** код в `tools/model_factory/`, рабочие артефакты и БД в `.broxy/model-factory/`.
- **Запрещено трогать (read-only / hard denylist):** `crates/`, `tools/gate2_lab/`, `tools/bench_v2/`, `docs/engineering/knowledge/MODEL-EXPERIMENTS-LEDGER.md`, `.broxy/wave6-ml/`, живой контур Vint, `.broxy/gate2-candidate/` и одноразовый слепой экзамен `.broxy/ood-exam-v3/` (`ood_audit*` и `ood-exam-v3` заблокированы на уровне файловой системы до `open()`).
- **Чистота рантайма:** 100% стандартная библиотека Python 3.13 (0 внешних пакетов, 0 CDN, 0 узлов `ast.Assert`, запуск под `python3 -OB`).
- **Веб-дашборд:** привязка строго к `127.0.0.1`, проверка `Host`, `Origin`, per-process CSRF-токен (`X-Factory-Token`), строгий `CSP` без `'unsafe-inline'`, middleware-фильтр `privacy_guard` на каждом ответе.

## Основные команды CLI (`python3 -OB tools/model_factory/factory.py`)

```bash
# 1. Инициализировать SQLite и загрузить реальную историю прогонов Broxy + снять текущий баланс Colab (read-only)
python3 -OB tools/model_factory/factory.py seed --probe-colab

# 2. Показать сводку состояния, квот Colab и расчёта ночного цикла (JSON)
python3 -OB tools/model_factory/factory.py status

# 3. Запустить локальный веб-дашборд на 127.0.0.1:8765
python3 -OB tools/model_factory/factory.py serve --host 127.0.0.1 --port 8765

# 4. Сгенерировать автономный Zero-Trace HTML-снимок дашборда (с графиками и объяснялками)
python3 -OB tools/model_factory/factory.py snapshot

# 5. Прогнать офлайн-интерпретацию результатов кандидата против чемпиона
python3 -OB tools/model_factory/factory.py eval <bundle.json> <output_dir>

# 6. Спланировать detached-запуск в Google Colab (dry-run по умолчанию, 0 VM)
python3 -OB tools/model_factory/factory.py plan-colab --unit-name broxy-mf-demo --backend auto --probe-colab

# 7. Сверка и снятие блокировки после прерванного запуска Colab (`RELEASE_UNCONFIRMED`)
python3 -OB tools/model_factory/factory.py colab-recover <run_dir>
```

## Бюджет типового ночного цикла (эмпирические расчёты)
- Текущий баланс Colab (проверено `2026-12-26`): **`188.94 CU`**, `Active assignments: 0`, страховочный резерв **`25.00 CU`** -> доступно **`163.94 CU`**.
- **Синтетика `Zero-CoT` DeepSeek** (`B=8`, `thinking={"type":"disabled"}`, `0` сохранённых цепочек рассуждений, выход `87.5%`): **`$0.1037 / 1,000`** принятых триплетов (`2,000` триплетов = `6,000` текстов ≈ **`$0.2074`**, `~286` вызовов).
- **Тренировка на Colab GPU** (`45 мин` budget):
  - `Colab T4` (`~1.96 CU/ч`): **`~1.47 CU`** за цикл -> до **`~111` циклов** на текущем балансе.
  - `Colab L4` (`~4.82 CU/ч`): **`~3.62 CU`** за цикл -> до **`~45` циклов** на текущем балансе.
  - `Vint CPU` (`Global-Tail L8..L11` student + экспорт `SmoothQuant V7c + L05/L07` + офлайн-стенд): **`0.00 CU`**, **`$0.00`**, `~15 мин`.
- **Итого 1 ночной цикл:** **`1.47–3.62 CU` + `$0.21`**.

## Правила восстановления (Vint `AGENT-OPERATIONS.md`)
- **Возвращается автоматически:** SQLite WAL-журнал (`PRAGMA synchronous=FULL`) восстанавливает консистентность при открытии; `serve` запускается как stateless-процесс поверх `.broxy/model-factory/factory.db`.
- **Возобновляется вручную:** незавершённый или прерванный запуск Colab переходит в `RELEASE_UNCONFIRMED` (sentinel `.broxy/model-factory/colab/unconfirmed_release.json`) и жёстко блокирует все новые запуски до ручной/командной сверки `factory.py colab-recover <run_dir>` с двойным подтверждением `Active assignments: 0`.
- **Остаётся остановленным:** режим 24/7 (Ступенька 3, `NightlyBudgetPolicy.step3_enabled = False`) выключен по умолчанию и не устанавливает таймеров без явной приёмки владельцем Ступенек 1–2.

## Стратегия ступенек
1. **Ступенька 1 (готова):** архитектура, SQLite-реестр, бэклог моделей по 4 трекам, 3-стадийный стенд верификации и диагностики причин провала, управляемый Colab-планировщик/раннер с durable UUID и Zero-Trace изоляцией, локальный веб-дашборд и 6-секционные plain-карточки по всей истории прогонов Broxy.
2. **Ступенька 2 (следующий шаг):** подключение боевого генератора `Zero-CoT` синтетики из `zerocot_spec.json` с per-call USD-резервированием + первый полный сквозной цикл `диагностика -> Zero-CoT -> Colab/CPU -> авто-eval -> обновление карточки в дашборде` с отчётом по CU и `$`.
3. **Ступенька 3 (только после приёмки Ступенек 1–2):** systemd user timer с жёстким суточным лимитом (`<= 8.0 CU/сутки`, `<= $0.50/сутки`, резерв `>= 25 CU`).
