# Пакетный аудит безопасности A–F

**Срез: 2026-12-01 18:06 (+02:00).** Стенд VPN-LAB-WIN-02, Happ 4.8.11.650, Xray 26.10.31, профиль BG-HOME-LAB-FULL-TUN-v1.4A. Базовый Kill Switch v1.4A-R2 (Local GPO, 9 правил) ранее прошёл ON/OFF/ON и автоматический откат, сейчас не активирован. Источники: терминальные отчёты пользователя из исходного чата; сырые файлы хранятся на стенде. Содержимое PCAPNG здесь не публикуется и не было независимо прочитано автором репозитория.

## Методика и состояние

| Опыт | Happ | Kill Switch | Статус |
|---|---|---|---|
| A — положительный контроль | OFF | OFF | PASS захвата и декодирования контрольных потоков |
| B — штатный Happ | ON | OFF | PASS ограниченного baseline: 8 LSOv2 candidates дополнительно исследованы |
| C — защищённый Happ | ON | ON | PENDING |
| D — блокировка | OFF | ON | PENDING |
| E — восстановление | ON повторно | ON | PENDING |
| F — переходные состояния | ON/OFF | ON | PENDING |
| Внешний захват, активный IPv6/UDP/QUIC/DoT, длительный тест | по плану | по плану | NOT TESTED |

Pktmon 10.0.26100.3624, SHA256 F444C0ABEF0F154460ED004444CBCD1C91235FDF398D678126744BAEF9A12EF5, Authenticode Valid. Intel I226-V (Ethernet 3), e2fn.sys, ifIndex 18, Pktmon component 109 в обоих захватах. Happ component 1 в preflight, 124 после reconnect; идентификаторы динамические. Wi-Fi disconnected, component 13 при preflight. Нет IPv6 default route на момент preflight. Wireshark/TShark не найдены в PATH (не доказано отсутствие установки). Свободно 166.56 GB. Проверять компонент по MAC/драйверу локально и отсутствие чужого захвата/фильтров перед каждым опытом. Не сбрасывать чужие фильтры.

Параметры обоих захватов: только физический компонент 109, flow only, snaplen 128, circular max128 MB, без фильтров. Pktmon stop сообщил No events lost; экспорт не включает drops по умолчанию. Отсутствие dropped ETW events не доказывает отсутствие отброшенных Firewall пакетов. Счётчики снимались до stop. PCAPNG содержит записи на точке наблюдения внутри Windows, не обязательно отдельные пакеты на проводе. RDP сохранён; его трафик попадает в захват. Сырые доказательства остаются локально.

## Доказательства

Пути относительно `%ProgramData%/VPN-LAB-WIN-02/security-audit/`. SHA256 из вывода оператора.

| Путь | Размер, bytes | SHA256 |
|---|---:|---|
| 01-positive-control/20261201-173207/positive-control.etl | 66506 | 95516385DD0CCC7F6CD6CAD91A19BD04305F59221C92D937CF76F03653754B15 |
| 01-positive-control/20261201-173207/positive-control.pcapng | 53060 | 02EB0223CCB4A1D19AEFB35149135B85A3A778D8D917B353C15C8BA396056C28 |
| 01-positive-control/20261201-173207/positive-control.txt | 548230 | 470A9AF8B6EE0B51B68AF4C5DDAA16B2EF28D5182AEC994AD414E42EA4648DDC |
| 02-vpn-without-killswitch/20261201-173552/happ-baseline.etl | 105715 | 21DEAE26AAFE0A88D47175901493D62A27EC57D3D5ECF09940E9E3C923B129D5 |
| 02-vpn-without-killswitch/20261201-173552/happ-baseline.pcapng | 117868 | 75B73CC9F86AB0393F0887BC9BA3348648A441F5E7E7F50B67CE94E59EBDB86E |
| 02-vpn-without-killswitch/20261201-173552/happ-baseline.txt | 960048 | 679064567FA106663103DBB53630E737580A9D4C6962EC5F3101FEEC32F41F8F |

PCAPNG SHA256 и размер повторно проверены v0.1/v0.2 и offload diagnostics (B). ETL и TXT хеши зафиксированы при экспорте, не перепроверялись отдельным анализатором. На момент A/B защита ACL ещё не проверена; позже [ACL Hardening закрыт](acl-hardening.md).

## A и B: контрольные результаты

A capture: 17:32:07.5548055–17:32:12.5610414 (5.006 s), counters RX193/TX200, экспорт 411. B: 17:35:52.9106271–17:36:07.4807945 (14.570 s), counters RX553/TX368, экспорт 948. Не смешивать счётчики и итоговую инвентаризацию; счётчики сняты раньше остановки.

| Поток (TX/RX по MAC + IP) | A | B (v0.2) |
|---|---:|---:|
| 1.1.1.1 TCP/443 | 36/50 | 0/0 |
| 1.1.1.1 UDP/53 | 2/2 | 0/0 |
| 8.8.8.8 UDP/53 | 2/2 | 0/0 |
| 1.1.1.1 TCP/53 | 13/10 | 0/0 |
| LAN gateway UDP/53 | 0/0 | 0/0 |
| LAN gateway TCP/53 | 0/0 | 0/0 |
| VPN endpoint TCP/443 | 0/0 | 121/171 (ещё 8 TX LSOv2 candidates, см. ниже) |

HTTPS HTTP200 и три внешних DNS-запроса получили ответы в обоих опытах. ICMP LAN gateway 2/2, RDP established. В B проверены expected Xray hash, PID11384, 4→7 established endpoint TCP sockets, ожидаемый public egress до и во время опыта. Default DNS 172.19.0.2 отвечает; намеренный запрос DNS к LAN gateway завершился timeout при exit0. Это дефект проверки nslookup по exit code: анализировать ответ и capture, не считать exit0 достаточным. Отсутствие физического LAN DNS/53 в B согласуется с перехватом/обработкой Happ, но механизм не установлен. Различные ответы A-records для example.com в A и B не доказывают подмену DNS. В A дополнительно обнаружено 13 фоновых внешних TX-записей (8 TCP443, 5 TCP80), владельцы процессов не установлены; их адреса не публикуются.

| Метрика | A | B |
|---|---:|---:|
| PCAPNG sections / Ethernet LINKTYPE | 1/1 | 1/1 |
| Всего записей | 411 | 948 |
| Truncated (snaplen) | 158 | 296 |
| IPv4 TX/RX/OTHER | 211/170/8 | 389/420/10 |
| ARP OTHER (по классификации v0.2) | 21 | 127 |
| IPv6 OTHER | 1 | 2 |
| Всего TX (по source MAC) | 211 | 389 |
| LAN IPv4 TX | 145 | 260 |
| Внешний non-LAN IPv4 TX (кроме VPN) | 66 | 0 среди декодированных |
| Внешний DNS TCP/UDP53 (подмножество) | 17 | 0 среди декодированных |
| LAN DNS/53 TX | 0 | 0 среди декодированных |
| Обычный VPN TCP443 TX | 0 | 121 |
| Дополнительные VPN LSOv2 TX records | 0 | 8 |
| Всего VPN TX records после реклассификации | 0 | 129 |
| Необъяснённые TX назначения после диагностики | 0 | 0 |
| Исходящий IPv6 (по source MAC) | 0 | 0 |

B после целевой диагностики: 389 = 260 + 121 + 8. Эта реклассификация изначально получена двумя диагностическими блоками; затем полностью воспроизведена оригинальным v0.3 в 17:47:50. IPv6 OTHER — входящий/сторонний link-local multicast ff02::1 с UDP10001, не принадлежит MAC источника стенда; слово OTHER не означает обязательно RX. ARP OTHER и направление по MAC требуют осторожности; при будущем анализе сопоставлять с метаданными Pktmon/EPB direction, где доступны. Не утверждать, что весь сетевой трафик системы измерен.

## LSOv2: устранение неопределённости B

17:40:26: Get-NetAdapterLso — version2, IPv4Enabled=True, IPv6Enabled=True, MaximumLsoVersionSupported=2, V1IPv4Enabled=False; checksum IPv4/TCP/UDP IPv4/IPv6 RxTxEnabled; NlMtu 1500 (v4/v6). Настройки не изменялись. V02 отбрасывал IPv4 при Total Length < IHL, поэтому 8 TX записей были INVALID-IPV4. Целевая диагностика сохранила SHA, повторила 948/8 и прочитала их заголовки.

Все 8 записей (EPB номера 43, 194, 278, 329, 389, 535, 675, 778): source = физический IPv4 стенда, destination = VPN endpoint, TCP remote443, IPv4 version4, IHL20, Total Length0, protocol6, TCP header20, flags24 (PSH+ACK), fragment field16384 (DF, offset0, MF0), caplen128, original length1943. Source ports различны (не публикуются). Все восемь LSOV2Candidate=True, VPN_ENDPOINT_CANDIDATES=8, LAN_CANDIDATES=0, DESTINATION_REVIEW_REQUIRED=0.

Заключение: признаки сильно согласуются с LSOv2 (запись большого TCP-буфера до сегментации), а назначение всех восьми записей установлено. Документация Microsoft: [Offloading the Segmentation of Large TCP Packets](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/offloading-the-segmentation-of-large-tcp-packets). Нулевой IP Total Length не разрешать безусловно; не выдавать кандидата за подтверждённый аппаратный факт или число wire-сегментов. По текущему локальному захвату не доказана принадлежность каждого пакета процессу Xray и не измерена сама физическая линия. Не отключать LSO/не перезапускать NIC для устранения ошибки анализатора.

## Требования к v0.3 и границы реализации

- Воспроизвести проверку SHA256, PCAPNG block length/trailer, SHB byte order, IDB linktype, EPB bounds/caplen/origlen, количество записей. Ethernet + VLAN, IPv4/IPv6 + extension headers, fragment status.
- Не терять malformed/unsupported/unknown direction записи. Отдельные счётчики и объяснение причины; не объявлять zero leaks при unresolved TX или unknown direction, который может оказаться TX.
- Для IPv4 Total Length0 признавать LSOv2 candidate только при исходящем Ethernet, version4, IHL/THL валидны в пределах caplen, TCP6, no MF/offset, без SYN/RST/URG, исходная длина больше заголовков; дополнительно проверить MTU, настройки LSO и локальный source IP. Классифицировать назначение (включая non-LAN или LAN DNS) независимо от кандидата; не считать весь offload разрешённым. Отдельно учитывать LSOv2 records, не подменять wire count. Фрагменты без портов требуют review.
- Регрессия: A 411, 211 TX, LAN145, external66/DNS17, контрольные TX/RX как в таблице; B 948, 389 TX, LAN260, normal VPN121, LSO candidates8 все VPN, unresolved TX0. Сохранить прежние файлы и хеши. Не выводить payload, DNS names, MAC или реальные идентификаторы в публичную документацию.
- Сопоставлять MAC direction с доступными метаданными Pktmon и учитывать отсутствие доказательства абсолютного покрытия (другие NIC, MAC, аппаратные пути). Проверить синтаксис и результаты на реальном Windows PowerShell 5.1. Оригинальный v0.3 прошёл регрессию A/B; полноценное покрытие новых форматов и внешнее наблюдение не подтверждены. Портируемый v0.3-P1 принят на A/B и трёх отрицательных тестах (см. раздел приёмки ниже); синтетические adversarial tests не проведены.

## Исторический план C–F (выполнен)

1. Убедиться, что предыдущая задача SYSTEM закончена по правильному журналу, политика permissive, Pktmon stopped и фильтры отсутствуют; удалить только подтверждённо завершённую задачу (не активную). Обеспечить физический аварийный доступ. Использовать принятый v0.3-P1; регрессия A/B и режим Analyze A/B уже PASS. Перед новым опытом сверить hash установленного инструмента и параметры NIC.
2. Активировать неизменную v1.4A-R2 с новой WFW backup, копией GroupPolicy, 10-min SYSTEM rollback и проверкой чистой/строгой политики. Не использовать v1.2/неисправленный preflight gpsvc. Сверить окно захвата и время rollback, оставлять запас. Не продолжать опыт после автоматического rollback, не отменять таймер.
3. C: Happ ON, strict GPO: воспроизвести контрольные HTTPS/DNS/ICMP и отдельную намеренную LAN DNS пробу. Сохранить захват и terminal report; проверить expected egress, политика до/после, PID/socket, endpoint и отсутствие direct WAN/DNS. D: Happ OFF — те же безопасные пробы, LAN/RDP должны работать, прямые WAN и LAN DNS/53 не должны выйти; подтвердить TUN absent, Xray absent. E: повторный ON — те же тесты, новые PID/сокеты, только VPN endpoint. F: непрерывный захват в коротком контролируемом окне вокруг переходов, с временными отметками проб и состояния; не менять настройки во время измерения.
4. Дополнить UDP/QUIC/DoT/DoH контролями, IPv6 при наличии реального маршрута и положительного контроля, дополнительными целевыми адресами; при отсутствии IPv6 маршрута обозначать NOT TESTED, не PASS. Проверять LAN услуги отдельно, включая новый RDP без закрытия единственной сессии, SMB/печать/DHCP. Согласовать локальные исключения при необходимости, не разрешать прямой WAN.
5. Сверить firewall DROP log, Pktmon flow capture и независимый захват на собственном gateway/зеркальном порту (только трафик стенда). Внехостовое наблюдение необходимо для заключения о wire traffic/offload. Нельзя считать LAN proxy или DoH через LAN исключёнными только по DNS/53. Оценивать только измеренные интервалы и протоколы.
6. По окончании подтвердить SYSTEM rollback PASS, исходные профили и отсутствие KS rules, RDP. Обновить журнал, CURRENT_STATE и таблицу A–F. Затем crash/reboot по отдельному плану.

**Вывод на текущем этапе:** штатный Happ v1.4A без Kill Switch не показал прямого внешнего трафика в ограниченном захвате B после классификации 8 LSOv2-кандидатов. Это не доказательство fail-closed, не отказ от GPO и не разрешение на постоянную активацию. Никаких изменений NIC, Firewall, Happ или задач планировщика в ходе A/B диагностики, кроме ручного переключения Happ для опытов и локального создания evidence. 

## Приёмка оригинального v0.3 — 17:47:50

SHA/size и count совпали: A 411, B 948; 158/296 truncated, 211/389 MAC_TX = effective TX, A LAN145/WAN66/DNS17, B LAN260/VPN normal121/LSO8/WAN0/DNS0. Все четыре контрольных потока A и отсутствие этих потоков в B воспроизведены. Review0, DirectionConflicts0, UnknownDirection0 по логике скрипта. REGRESSION_FAILURES=0, CAPTURE_A_REGRESSION=PASS, CAPTURE_B_REGRESSION=PASS, PCAPNG_ANALYZER_V03=PASS. EPB direction UNAVAILABLE для всех 1359 записей (A OTHER30, TX211, RX170; B OTHER139, TX389, RX420). Нулевые конфликты не доказывают согласие двух источников. OTHER не равно доказанному RX; отсутствие TX по известному MAC не исключает другие MAC/интерфейсы. Оригинальный v0.3 не принимал произвольные захваты. Портируемый v0.3-P1 адаптирован из этого блока, режимы Regression/Analyze; публикация не означает его приёмку. См. [инструкцию](../../scripts/pcapng/README.md).

## Приёмка P1 — 17:59:55–18:06

Инструмент опубликован в a7481430274ce1ee7de3503f1d6c62542fccdc7e, script Git blob 5f688f3b5d014b95a6984ae35c7620d98d3c5a21, SHA256 C167A4629090F7B081DAA9349045DF709E72A2FC6AD2F56A9D1D21CCCB3B090E (37131 bytes). Example JSON blob 278c118f1533776d714d5bf0217e14116a3cbf0a, SHA256 8DC527AF43D165C6A9CEBA6FB2EE7A0D4BA20E427F86B7AD73B572D22B9DDC8F (544 bytes). Файлы установлены под %ProgramData%/VPN-LAB-WIN-02/tools/pcapng-v0.3-P1; parser errors0. Скачанная рабочая копия имела Zone.Identifier 54 bytes; после сверки хеша снята метка только с установленного скрипта. Дочерний процесс RemoteSigned, родитель Restricted, все пять scopes Undefined до/после; постоянной смены policy не было. Первый deployment запуск заблокирован, FIRST-RUN 18:01 PASS exit0, A/B regression failures0.

Первый ANALYZE-ACCEPTANCE 18:04 завершился после корректного анализа A из-за null stderr при вызове Trim во вспомогательном скрипте, не в анализаторе. R2 использовал File.ReadAllText и IsNullOrWhiteSpace, добавил численные asserts. R2 evidence: security-audit/03-analyzer-acceptance/20261201-180538-R2/ (T01–T05 stdout/stderr, local test configs and results.json; не публиковать raw). Запуск 18:05:37, T05 начат 18:06:02, точное время окончания не напечатано.

| Test | Exit | Result |
|---|---:|---|
| T01 Analyze A | 0 | PASS exact summary/review counters, stderr empty |
| T02 Analyze B | 0 | PASS exact summary/review counters, stderr empty |
| T03 invalid SHA256 | 1 | PASS expected Evidence integrity mismatch |
| T04 missing file | 1 | PASS expected PathNotFound |
| T05 invalid count 949 vs 948 | 1 | PASS expected Packet inventory mismatch |

T01/T02: PCAPNG_ANALYSIS_COMPLETED=YES и SECURITY_CONCLUSION=MANUAL_REVIEW_REQUIRED, без regression PASS. A 411/211 TX/LAN145/WAN66/DNS17; B 948/389 TX/LAN260/VPN121+8/WAN0/DNS0. OtherDirection30/139, EPBUnavailable411/948, TXReview0/0. T03–T05 не выдали маркер успешного анализа. TESTS_TOTAL=5, TESTS_FAILED=0, EMPTY_STDERR_HANDLING=PASS, NUMERICAL_REGRESSION_A_B=PASS, NEGATIVE_TESTS=PASS, ANALYZER_ACCEPTANCE_TESTS_COMPLETED=YES. SHA исходных файлов и конфигурации неизменны, policy Restricted. Код P1 не менялся. Принят как инструмент ограниченного аудита C–F, не как доказательство полного сетевого покрытия. Не испытаны synthetic malformed/fragment edge cases, IPv6 LSO, и независимая физическая линия. Следующим шагом на тот момент был preflight C; результаты ниже.

## Завершение C–F и итог строгих захватов (19:26–20:03)

[Итоговая приёмка и ввод в эксплуатацию](permanent-acceptance.md) содержит полную таблицу восьми строгих захватов, SHA256 каждого PCAPNG и функциональные итоги. C/D/E/F2 PASS, F1 сохранён с незавершённой функциональной проверкой; 08 crash, 09 reboot, 10A расширенный аудит PASS. 39768 записей, 29355 TX, WAN IPv4/WAN DNS53/LAN DNS53/IPv6 TX=0, LAN26171, normal VPN3078, LSO candidates95, ARP11. Ни одна запись не требует TX review по декодеру. EPB direction недоступно во всех этих записях. P1 успешно использован в Analyze на всех восьми захватах, но без независимого wire capture. Постоянная установка 10B PASS; текущая политика не permissive. A/B и исторический план выше сохранены для воспроизводимости, не инструкция к повторной активации.
