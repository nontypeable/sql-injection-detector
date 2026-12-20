# Спайк: AIR в Maude

Цель спайка — увидеть, что нормализация AIR как переписывание термов в Maude
даёт на примере, где Go-прототип без нормализации уязвимость не находит.

- `air.maude` — модуль `AIR-TAINT`: AIR-инструкции как термы, taint-правила,
  нормализация памяти (`field_addr`/`store`/`load` → подстановка значений),
  проверка стоков.
- `air2maude/main.go` — конвертер AIR JSON → Maude-терм `program` из `sast -air`.
- `run.sh` — запускает всё вместе и печатает три `reduce`.

## Запуск

```sh
./spike/maude/run.sh ./testdata/01_direct
./spike/maude/run.sh ./testdata/05_struct_carrier
./spike/maude/run.sh ./testdata/02_safe_param
```

## Результаты

| Пример | Taint без нормализации | Taint с нормализацией |
| --- | --- | --- |
| `01_direct` | `finding(3, 5)` | `finding(3, 5)` |
| `05_struct_carrier` | `noFindings` | `finding(3, 9)` |
| `02_safe_param` | `noFindings` | `noFindings` |

В `05_struct_carrier` AIR содержит `alloc → field_addr → store` и затем
`field_addr → load`. Нормализация схлопывает память: `load` поля `%7`
становится значением `%3` (source), и `concat` получает tainted-аргумент.
Без нормализации taint видит только `load %7` от не-tainted адреса.

## Ограничения спайка

- одна функция, без межпроцедурного анализа;
- блоки просто склеиваются в порядке списка (без CFG и fixed point);
- нормализация покрывает только локальные поля (`cell(база, индекс)`) и
  не моделирует алиасы/утечку указателей;
- это не замена Go-бэкенду, а проверка идеи перед выбором бэкенда (M3).
