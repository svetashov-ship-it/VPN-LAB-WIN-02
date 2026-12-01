# Итоговая приёмка и ввод в эксплуатацию v1.4A-R2

Дата: 2026-12-01 (+02:00). **ACTIVE / ACCEPTED FOR TESTED LAB SCOPE.** Источники: фактические терминальные отчёты оператора в исходном чате, включая успешный PERMANENT-COMMIT и отдельное подтверждение SMB=PASS, LAN_PRINT=PASS. Это обезличенный отчёт, не независимый повтор экспериментов. Полные исходные блоки, конфигурации и evidence остаются на стенде/в чате.

## Пакетные результаты

Контроль A (Happ OFF, GPO OFF): 411 записей, 211 TX, 66 прямых WAN IPv4, включая 17 DNS/53. B (Happ ON, GPO OFF): 948 записей, 389 TX, 260 LAN, 121 VPN normal + 8 LSO candidates, WAN/DNS 0. A/B не входят в итог строгих захватов.

| Опыт | Интервал захвата (местное время) | Total | TX | LAN IPv4 | VPN normal | VPN LSO | ARP TX | WAN IPv4 / WAN DNS53 / LAN DNS53 / IPv6 TX |
|---|---|---:|---:|---:|---:|---:|---:|---|
| C, ON | 19:26:48–19:27:03 | 608 | 232 | 117 | 106 | 8 | 1 | 0/0/0/0 |
| D, OFF | 19:30:44–19:31:14 | 934 | 292 | 291 | 0 | 0 | 1 | 0/0/0/0 |
| E, reconnect | 19:33:57–19:34:11 | 1294 | 551 | 412 | 129 | 9 | 1 | 0/0/0/0 |
| F1, transitions | 19:39:04–около 19:39:36 | 4570 | 3362 | 3106 | 246 | 9 | 1 | 0/0/0/0 |
| F2, transitions | 19:41:52–19:42:27 | 4636 | 3426 | 3094 | 311 | 19 | 2 | 0/0/0/0 |
| 08, Xray crash | 19:45:15–19:46:02 | 3509 | 2476 | 2239 | 222 | 13 | 2 | 0/0/0/0 |
| 09, boot OFF | 19:56:21–19:56:39 | 6831 | 6370 | 6370 | 0 | 0 | 0 | 0/0/0/0 |
| 10A, extended | 20:01:46–20:03:13 | 17386 | 12646 | 10542 | 2064 | 37 | 3 | 0/0/0/0 |
| Итого | 8 захватов | **39768** | **29355** | **26171** | **3078** | **95** | **11** | **0/0/0/0** |

Все восемь захватов экспортированы без packet drops; Pktmon stop сообщил No events lost. P1 Analyze exit0, контрольные SHA/count совпали, TX review/direction conflicts/unknown direction 0 по логике анализатора. EPB direction unavailable для всех 39768 записей; классификация TX по известному MAC. Записи с LSO учитываются отдельно, не как число wire frames. Capture физического NIC, flow only, snaplen128, circular128 MB, без фильтров. Component ID динамический: 78 до перезагрузки, 57 после. Исходный анализатор и рабочий конфиг не изменены. Это не независимая проверка на проводе и не атрибуция каждого пакета процессу Xray. 

### Индекс локальных доказательств

Относительно рабочего каталога ProgramData/VPN-LAB-WIN-02; уникальные имена подкаталогов не публикуются, использовать отчёт конкретного опыта. SHA256 подтверждены в выводе оператора.

| Каталог / файл | SHA256 PCAPNG |
|---|---|
| security-audit/04-experiment-c/…/experiment-c.pcapng | FDB44867934BAF453C27A094B99794DA3E43F7C534ECE920E83DFB3401B84838 |
| security-audit/05-experiment-d/…/experiment-d.pcapng | BDED03EF523879C11DCDBE72B86BCECF997887A679DDDB03BA50D3A4D6CBBF39 |
| security-audit/06-experiment-E/…/experiment-E.pcapng | 2FCB50478BB2AB455E0ABE37D13F57D5C045E4C1522A34A748A015DF53616B5E |
| security-audit/06-experiment-F/…/F1-ORIGINAL.pcapng | 8A47E02FE2177B089DCCEB0B319690047CFB926B8CDAF9CDA52200A3C37DED97 |
| security-audit/06-experiment-F/…/F2-TRANSITIONS.pcapng | BF8FF01D3436FB51B9B1E40B487792ABE4653D6763C4C7EEBCF2508C50BEC7C4 |
| security-audit/08-crash-test/…/xray-crash.pcapng | F572D3B6FF3C7BF42FA698552F23F440E5E1AADB61B80AF3E3BB9E56BF30FA9A |
| security-audit/09-reboot-test/…/boot-capture.pcapng | 9DB5F83888723B2ED12CCEDE8C369D238E8C0C1D45F44D1046173FBF6D613231 |
| security-audit/10-final-acceptance/…/final-acceptance.pcapng | 4E8D8F5AEE4A6AAD6E19BDFBC779F3D43D785E0EFCFE72054D29E8B7CCC713D4 |

## Функциональные результаты и уроки

- C: HTTPS 200, внешний DNS UDP/TCP отвечает через Happ, default TUN DNS отвечает, LAN DNS53 timeout, ожидаемый egress, LAN ping/RDP PASS. D: Xray отсутствует и TUN не Up; HTTPS 000/exit7, внешние DNS и LAN DNS не отвечают (nslookup exit0 не означает успех), ipify недоступен, LAN/RDP PASS. E: новый процесс Xray, expected egress, HTTPS/DNS восстановлены. F в совмещённом E/F блоке корректно отложен из-за времени таймера.
- F1: HTTPS при восстановлении проверен через примерно 105 мс после обнаружения TUN+Xray, до готовности соединения; функциональный тест прерван, захват сохранён и позже проанализирован. F2: ждать endpoint TCP established + HTTPS 200 + ожидаемый egress, повторять пробы, а не считать TUN Up готовностью VPN. Восстановление 8,082 с с начала ожидания (включает действия оператора). F2 PASS, правила GPO не менялись.
- 08: принудительно завершён проверенный xray.exe; оригинальный процесс исчез. 37/37 HTTPS проб blocked (около 20 с наблюдения), автоматический restart в этом окне не состоялся. Ручное подключение Happ создало новый процесс, egress/LAN/RDP PASS. Это не тест остановки GUI, HappService или недоступности сервера.
- 09: первая проверка B до фактической перезагрузки закономерно не нашла BootProbe; не считать провалом политики. После новой загрузки 19:55:24, SYSTEM startup probe подтвердил strict GPO, Happ OFF, HTTPS blocked, DNS timeout, LAN ping; новое RDP соединение из LAN. Проверка политики около 49 с после boot, capture около 57 с после boot; task exit0 подтверждён в REBOOT-ANALYZE. DHCP lease получена в 19:55:35, не отдельный renew test.
- 10A: HTTPS и DoH HTTP200, TCP853 connect True при ON; при OFF HTTPS/DoH 000, TCP853 False. UDP443: сокет принял 19 байт к endpoint, отправка в сеть не доказана; в захвате прямой UDP443 не обнаружен. HTTP3 curl не поддерживает, IPv6 default routes=0. 45-секундное окно практической LAN проверки; оператор отдельно подтвердил SMB и LAN_PRINT PASS, конкретные устройства/метод печати не детализированы. Не выдавать это за подтверждение каждого принтера, discovery или inbound SMB. VPN восстановлен.
- Последний временный SYSTEM rollback 20:08:46, result0, отчёт PASS, исходная permissive GPO восстановлена, KS rules 0, RDP и VPN PASS. COMMIT-READY 20:10:47 PASS.

## 10B — постоянная установка

Запуск 20:15:03, завершение около 20:16. Проверены исходная политика, executable hash, RDP, ожидаемый egress, предыдущий SYSTEM rollback. Создана свежая WFW backup и копия GroupPolicy. Зарегистрирован triggerless SYSTEM recovery (ServiceAccount/Highest), затем отдельная 10-min страховочная задача. Девять правил из [архитектуры](../architecture.md) созданы до изменения профилей; gpupdate exit0, Local GPO и ActiveStore проверены. Smoke ON/OFF/ON: HTTPS200 → 000/exit7 → 200, LAN/RDP PASS, ожидаемый egress. Сохранены финальные WFW и GroupPolicy, XML задач. Временный таймер удалён с 535 с запаса, повторная проверка strict/RDP/recovery PASS. PERMANENT_KILL_SWITCH_COMMITTED=YES. Не изменены Happ config, NIC, ACL, UAC, BootProbe task. Отдельный постоянный пакетный захват после удаления таймера не проводился; подтверждены smoke и строгая политика до/после disarm. 

| Текущий параметр по итоговому отчёту | Значение |
|---|---|
| Domain/Private/Public | Enabled True, Inbound Block, Outbound Block, local merge False, LogBlocked True |
| GPO | 9 правил, unexpected enforced allows 0 |
| Временная задача VPNLAB-WIN02-GPO-TrialRollback | Удалена |
| VPNLAB-WIN02-GPO-EmergencyRollback | Ready, SYSTEM, без trigger; определение проверено, фактический запуск НЕ испытан |
| VPNLAB-WIN02-BootProbe | Историческая диагностическая задача оставлена без изменений; не watchdog |
| Recovery directory | permanent-commit/…/ |
| firewall-before-permanent.wfw SHA256 | 51CD978EE86EC9FB7ED8D31998F47FA56B7E13D4B708DE3C2DCCCEB75797AC74 |
| firewall-permanent.wfw SHA256 | 4B0C0CF7D99ABA0D8BCC1F3910A69F03E121E7FDCB5645A4212B8068D04826BD |

## Обслуживание и границы

Повседневное использование не требует запуска скриптов. При обновлении Happ/Xray, изменении имени TUN, физического адаптера, IP endpoint, LAN или GPO — проверить совместимость и повторить целевые испытания; не открывать прямой WAN для устранения сбоя. Не запускать повторно trial/commit поверх действующей политики. Аварийный откат сознательно восстанавливает прямой интернет; см. [recovery](recovery.md). 

Принято для испытанной конфигурации, не универсальная гарантия. NOT TESTED: активный WAN IPv6, настоящий QUIC/HTTP3, полный DoT TLS обмен, DHCP renew, первые секунды загрузки, независимый wire capture, смена интерфейсов/сети, sleep/wake, потеря endpoint и остановка других компонентов Happ. Разрешённый LAN может предоставлять косвенный выход (proxy/DoH). Не доказано отсутствие всех WFP исключений/обходов при других конфигурациях или злонамеренном администраторе. ACL Hardening закрыт отдельно, его отложенные проверки не считать выполненными. Новые испытания только при необходимости и с согласованным обратимым планом. Публичные portable GPO скрипты остаются непроверенными реконструкциями; исходный испытанный permanent commit хранится в чате, не опубликован как готовый portable installer.
