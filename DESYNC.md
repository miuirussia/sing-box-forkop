# Desync

`desync` — прямой outbound, который разбивает начало TCP-соединения и отправляет
подставные TCP/UDP-пакеты. Автообучение подбирает TCP-стратегию для домена и сети.

## Настройка

Минимальный конфиг с SOCKS/HTTP-прокси на `127.0.0.1:2080`:

```json
{
  "dns": {
    "servers": [{"type": "udp", "tag": "dns", "server": "1.1.1.1"}]
  },
  "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 2080}],
  "outbounds": [{"type": "desync", "tag": "dpi", "preset": "auto", "domain_resolver": "dns"}],
  "route": {"final": "dpi"}
}
```

```sh
sing-box check -c config.json
sing-box run -c config.json
curl --proxy socks5h://127.0.0.1:2080 https://example.org/ -v
```

Замените DNS-сервер и проверяемый домен на свои. В существующей конфигурации
направьте нужные домены и IP в outbound `dpi` правилами маршрутизации.
Для QUIC нужен inbound с поддержкой UDP, например TUN или SOCKS UDP.

## Пресеты

| `preset` | TCP | UDP |
| --- | --- | --- |
| `auto` (по умолчанию) | `split` и автообучение | Без изменений |
| `none` | Без изменений | Без изменений |
| `split` | Разбиение в `1,midsld` | Без изменений |
| `tlsrec` | Разбиение TLS-записи в `midsld` | Без изменений |
| `flowseal-general` | `multisplit`, overlap 568 байт из `tls_4pda` | QUIC fake ×6, Discord fake ×6 |
| `flowseal-youtube` | TLS: overlap 681 байт из `tls_google`, IPv4 ID=0; HTTP как в `flowseal-general` | Как в `flowseal-general` |
| `flowseal-simple` | Fake ×6 с timestamp −600000 | Как в `flowseal-general` |
| `flowseal-fake-tls-auto` | TLS: zero4 ×11 + TLS fake ×11; HTTP: `tls_sferum` ×11; затем `multidisorder` | QUIC: два fake-шаблона и +32 байта; Discord: два fake-блока |

Пакетные TCP-операции требуют Linux, `CAP_NET_RAW` и `CAP_NET_ADMIN`.
`split` и `tlsrec` работают через обычный сокет. Для `tcp_ts` нужны согласованные
TCP timestamps; без них соединение завершится ошибкой.

У остальных пресетов автообучение выключено. Чтобы включить его, добавьте
`"auto_tune": true`. При обучении меняется только TCP-стратегия, UDP остаётся
как в выбранном пресете.

## Свои профили

`profiles` целиком заменяет профили пресета. Пустой массив отключает
преобразования. Исполняется первый профиль, совпавший по сети, порту и payload.

```json
{
  "type": "desync",
  "tag": "dpi",
  "profiles": [
    {
      "network": "tcp",
      "payload": ["tls_client_hello"],
      "stages": [
        {
          "kind": "fake",
          "blob": "fake_default_tls",
          "tcp_seq": -10000,
          "tcp_ack": -66000,
          "repeats": 6
        },
        {"kind": "multidisorder", "pos": "1,midsld"}
      ]
    },
    {
      "network": "udp",
      "ports": ["443"],
      "payload": ["quic_initial"],
      "out_range": "1:2",
      "stages": [{"kind": "fake", "blob": "quic_google", "repeats": 6}]
    }
  ]
}
```

| Поле профиля | Значение |
| --- | --- |
| `name` | Необязательное название |
| `network` | `tcp` или `udp`, обязательно |
| `ports` | Порты и диапазоны: `["443", "50000-50100"]`; пропуск означает любые |
| `payload` | Типы данных; пропуск означает любые |
| `stages` | Последовательность операций, от 1 до 16 |
| `out_range` | Только UDP: номера исходящих датаграмм, включительно; по умолчанию `1:1` |

Типы payload: `tls_client_hello`, `http_req`, `quic_initial`, `stun`,
`discord_ip_discovery`, `unknown`, `all`. Фильтр `payload` можно указать
и у отдельной операции. Максимум — 32 профиля.

TCP обрабатывает первый ClientHello или HTTP-заголовки. На сборку отводится
250 мс и 256 КиБ; неполные данные передаются без изменений. UDP считает
датаграммы отдельно для каждого адреса, включая не совпавшие по payload.
`out_range` начинается с 1 и ограничен 1024.

## Операции

| `kind` | Действие и параметры |
| --- | --- |
| `split` | Последовательная отправка TCP-частей по `pos`; должна быть последней операцией |
| `tlsrec` | Разбиение TLS-записи по `pos`; должна быть первой операцией |
| `fake` | Отправка `blob` перед оригиналом; TCP или UDP |
| `multisplit` | TCP-части по `pos` в прямом порядке |
| `multidisorder` | TCP-части по `pos` в обратном порядке |
| `fakedsplit`, `fakeddisorder` | Две TCP-части с fake-вставками; используется первая точка из `pos` |
| `hostfakesplit` | Подставной hostname и настоящий Host/SNI; поля `host`, `midhost`, `nofake2`, `disorder_after` |
| `tcpseg` | Дополнительный включительный TCP-диапазон, например `"pos": "0,1"` |
| `udplen` | Изменение длины UDP: `increment`, необязательные `min`, `max`, `pattern` |

`pos` — смещение от нуля или список смещений через запятую. Отрицательные
значения отсчитываются от конца. Маркеры: `host`/`sni`, `endhost`, `midsld`,
`sniext`, `extlen`; допустимы смещения вроде `sni+1` или `endhost-1`.
`midsld` указывает на середину предпоследней DNS-метки, а для однобуквенной —
сразу после неё. `sniext` указывает на данные расширения SNI после его заголовка.
Неразрешённые маркеры пропускаются. Точки `tlsrec` должны быть внутри данных записи.

Параметры пакетных TCP-операций:

- `repeats`: число отправок, максимум 16; 0 или пропуск означает 1.
- `tcp_seq`, `tcp_ack`, `tcp_ts`: знаковые 32-битные приращения.
- `tcp_ts_up`: поставить timestamp первым TCP option; `tcp_md5`: добавить
  MD5-подпись; `badsum`: неверная контрольная сумма.
- `tcp_flags_set`, `tcp_flags_unset`: флаги через запятую, например `ACK,PSH`.
- `ip_ttl`, `ip_autottl` (`delta,min-max`), `ip_id` (`zero` или `rnd`).
- `seqovl`, `seqovl_pattern`: длина и шаблон префикса перед начальным TCP sequence.
- `delay`: задержка между отправками, до 10 с; также поддерживается у `split`.
- `nodrop`: продолжить операции, не помечая оригинал обработанным.
  Он отправится после цепочки, если последующие операции его не заменят.
  Без `nodrop` разбиение заменяет оригинал и завершает обработку.

Fake без подходящих sequence/checksum/MD5/timestamp/TTL-параметров может попасть
в поток сервера. AutoTTL оценивает маршрут по SYN-ACK; без наблюдения используется
`ip_ttl`.

Встроенные blob: `fake_default_tls`, `tls_google`, `tls_4pda`, `tls_sferum`,
`quic_google`, `quic_google2`, `quic_google3`, `discord`, `stun`, `zero4`,
`reasm_data`, `0x00000000`. Свои данные задаются как `hex:...` или `base64:...`,
до 60000 байт. Для TLS blob доступен `tls_mod`: `rnd`, `dupsid`, `padencap`, `sni=...`.

UDP fake отправляется с исходного сокета и порта. Его TTL восстанавливается
перед отправкой оригинала. `udplen` дописывает повторяемый `pattern` либо обрезает
датаграмму при отрицательном `increment`; содержимое QUIC-пакета не пересобирается.

## Автообучение

Включается через `preset: "auto"` или `auto_tune: true`. По умолчанию проверяются
`split`, `tlsrec` и четыре пресета `flowseal-*`. Свой набор задаётся в
`adaptive.candidates`; пустой массив оставляет только исходную стратегию.

| Поле `adaptive` | По умолчанию | Диапазон |
| --- | --- | --- |
| `max_attempts` | 3 | 1–8 |
| `max_concurrent` | 2 | 1–16 |
| `max_entries` | 1024 | 16–16384 |
| `ttl` | `24h` | `1m`–`168h` |
| `timeout` | `10s` | `1s`–`1m` |
| `max_buffer` | 32768 | 512–65536 байт |
| `network_id` | Пустая строка | Метка сети, до 256 байт |

Повторяется только полный ClientHello без early_data и последующих данных.
HTTP-запросы не повторяются. После ответа сервера или FIN повторы прекращаются.
`timeout` ограничивает подключение, первую запись и ожидание ответа.

Оценки разделяются по стратегии, адресу/домену и сети. Смена маршрута сбрасывает
выбор для текущей сети. Для сохранения результатов при перезапуске включите
`experimental.cache_file.enabled`.

## Команды и API

```sh
sing-box desync capabilities
sing-box desync profiles
sing-box desync profiles flowseal-general
sing-box desync describe
sing-box desync check 'preset=flowseal-general'
sing-box desync export '{"preset":"split","auto_tune":false}'
sing-box desync probe --strategy 'preset=auto' --target https://example.org/
sing-box desync probe --target https://example.org/ --sweep
sing-box desync probe --target https://example.org/ \
  --candidate 'preset=split' --candidate 'preset=flowseal-general' --attempts 3
```

`check`, `import`, `export` принимают JSON или поля в формате `key=value`.
`probe` проверяет TLS/HTTP. `--sweep` сравнивает фиксированные стратегии с direct
на одном IP и возвращает outbound для конфигурации. При равном числе успешных
запросов выбирается direct.

Clash API: `GET /desync` — статистика, `DELETE /desync` — очистка.
Параметр `?outbound=dpi` ограничивает запрос одним outbound.

Проверки транспорта: [tests/desync/README.md](tests/desync/README.md).
