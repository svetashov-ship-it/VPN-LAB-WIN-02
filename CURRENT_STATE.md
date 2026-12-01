# CURRENT_STATE — 2026-12-01, после PERMANENT-COMMIT (около 20:16, +02:00)

**ACTIVE / ACCEPTED FOR TESTED LAB SCOPE. Kill Switch v1.4A-R2 активирован постоянно.** Последний отчёт оператора: три профиля Block/merge False, девять GPO rules, unexpected enforced allows 0, VPN/RDP PASS; ON/OFF/ON smoke PASS, временный таймер удалён. Аварийная задача SYSTEM без расписания зарегистрирована, фактический запуск не испытан. См. [итоговую приёмку](docs/operations/permanent-acceptance.md).

## Решение о закрытии ACL Hardening

**CLOSED — OBJECTIVE ACHIEVED, дополнительные проверки отложены.** Постоянная защита только рабочего каталога активна по отчёту ACL COMMIT: на тот момент 84/84 объектов, 33 каталога, 51 файл, два явных FullControl ACE SYSTEM/Administrators на защищённом корне, 83 наследующих потомка. Содержимое файлов, владельцы/группы и ProgramData сохранены. Автоматический откат реальных DACL от SYSTEM испытан PASS 84/84 в 19:03, затем COMMIT PASS. На момент ACL COMMIT новый ACL-таймер удалён, прежние завершённые ACL и GPO задачи сохранены; позднее GPO trial задачи заменялись и финальный таймер удалён. Историческая проверка после ACL 19:06–19:07: Firewall enabled/outbound Allow, Happ TUN Up, HappService и Schedule Running, существующий RDP established; полного повторного аудита ACL после роста дерева не проводилось.

Независимый raw ACE post-audit не получен; непривилегированный тест ABORTED (административный токен, EnableLUA=0); Restricted Token отменён. UAC не менять. Эти проверки не блокируют Kill Switch. Не расширять объём работ вне основной задачи. Подробности и ограничения: [ACL Hardening — итог и закрытие](docs/operations/acl-hardening.md).

## Подтверждённое окружение

| Параметр | Значение |
|---|---|
| ОС | Windows 11 Pro x64, build 26100, WORKGROUP |
| Оболочка | Windows PowerShell 5.1, администратор |
| Happ | 4.8.11.650 (было 4.8.3.640) |
| Xray | 26.10.31, a4a3dff, go1.27.3 windows/amd64 |
| Xray SHA256 | D5B558191CCCB1E92A5772B68B8CAB67717B26F634B0F15153215F65AE982A7E (не изменился после обновления Happ) |
| Happ SHA256 | BA997D6B358ECC18DBC911C9053DC32818AC1E4467222ADF8B9360A39AF52347 |
| TUN | happ-xray, ifIndex 47 при preflight, Xray TUN, IPv4 172.19.0.1/30, DNS 172.19.0.2; Pktmon component 1 → 124 после переподключения |
| Pktmon | 10.0.26100.3624, подпись Valid, Intel I226-V component 109 (A/B), 78 (C–08), 57 после reboot, ifIndex 18; LSOv2 IPv4/IPv6 enabled, MTU 1500 |
| Физическая сеть | Ethernet 3, ifIndex 18, Intel I226-V, DHCP, IPv4 /24; Wi-Fi 2 отключён |
| DNS физической сети | LAN gateway; DHCP lease 30 минут на момент проверки |
| Сетевой профиль | Public для Ethernet и TUN при аудите |
| RDP | TCP/UDP 3389, NLA включена, клиент из той же LAN |
| Принтеры | Две Kyocera через Remote Desktop Easy Print; прямые IP не установлены |
| Службы | BFE, MpsSvc, Schedule Running при активации; gpsvc Automatic с RPC trigger, gpupdate exit 0. Постоянное Running для gpsvc не требуется. HappService ранее Auto/Running |
| Исполняемый файл Xray | C:\Program Files\FlyFrogLLC\Happ\core\xray.exe |
| VPN endpoint | фиксированный IPv4, TCP 443, тот же наблюдаемый egress; адрес не публикуется |
| Активный тестовый профиль | BG-HOME-LAB-FULL-TUN-v1.4A, импортированный JSON |
| Последний подтверждённый Firewall | Domain/Private/Public Enabled=True, Inbound=Block, Outbound=Block, local rule merge=False, LogBlocked=True; 9 GPO rules, unexpected enforced allows=0 |
| Rollback tasks | Последний trial rollback PASS 20:08:46; новый страховочный таймер удалён при COMMIT. VPNLAB-WIN02-GPO-EmergencyRollback Ready, SYSTEM, triggerless; BootProbe сохранён. Историческая ACL-задача отдельна. |

Локальные адреса, имя ПК и WAN-IP намеренно исключены из публичной версии. Их фактические значения доступны в первоначальных отчётах на стенде и в исходном чате. Адрес 172.19.0.2 является наблюдаемым DNS TUN, не внешним DNS.

## Итоги этапов

| Этап | Статус |
|---|---|
| 01 PREFLIGHT | PASS |
| 02 TUN-BASELINE | PASS: выходные IP различаются, RDP сохраняется ON/OFF |
| 03 FIREWALL-BACKUP | PASS: файлы и SHA256 проверены; импорт WFW отдельно не испытан |
| 04 POLICY-CANDIDATE / LAN-RDP | PASS для аудита; политика уточнялась |
| 05 ROLLBACK-PREFLIGHT | PASS: SYSTEM запускается по таймеру и читает backup |
| 06 GPO-PREFLIGHT / GPO-ROLLBACK-TEST | PASS: локальная GPO доступна и реальная запись/откат проверены |
| 06 FAIL-CLOSED v1.3 | PASS активации, FAIL стабильности VPN |
| 07 LEAK-TEST v1.3 | PASS ограниченных OFF-тестов HTTPS, LAN gateway и RDP; ON-тест FAIL |
| 07 ROLLBACK-VERIFY | PASS реального отката строгой политики |
| 07 HAPP-PROFILE-AUDIT | аудит выполнен; runtime JSON через аргументы процесса не найден |
| 07 JSON-BASELINE v1.4A | PASS без строгого Firewall |
| 07 TRIAL-RESET | PASS, повторный запуск обнаружил уже удалённую задачу |
| 07 GPO-TRIAL-V14A | ABORTED 16:51:05: gpsvc не Running; до изменений |
| 07 GPSVC-PREFLIGHT | PASS 17:01:21–24: Automatic/RPC trigger, gpupdate exit 0, events 8004/5016 |
| 07 GPO-TRIAL-V14A-R2 | PASS 17:04:01: 9 GPO rules, all profiles Block/merge False, unexpected allows 0, VPN/RDP PASS |
| 07 LEAK-TEST-R2 | PASS 17:05:13 / 17:05:35 / 17:06:09: ON/OFF/ON, Xray PID 11124 → absent → 8336, HTTPS 200/000/200, LAN gateway and RDP PASS |
| 07 ROLLBACK-VERIFY-R2 | PASS 17:17:40: SYSTEM rollback, exit 0, KS rules 0 in both stores |
| 07B PKTMON-PREFLIGHT | PASS 17:26:28 |
| 07B CAPTURE-POSITIVE-CONTROL | ABORTED 17:30:44 (TUN Up); затем READY 17:31:15 и PASS 17:32:05–12 |
| 07B PCAPNG-ANALYZER-V01 | PASS 17:34:08, 411/411, четыре контрольных внешних потока и ICMP подтверждены |
| 07B CAPTURE-HAPP-BASELINE | PASS захвата 17:35:49–17:36:07, 948 записей |
| 07B PCAPNG-ANALYZER-V02 | PASS регрессии A/B 17:38:34; B: 8 INVALID-IPV4 требовали проверки |
| 07B PCAPNG-OFFLOAD-DIAGNOSTICS | PASS 17:40:26: 8/8 LSOv2 candidates → VPN endpoint, review 0 |
| 07B PCAPNG-ANALYZER-V03 | PASS 17:47:50: 1359 records, 8 LSO candidates, A/B regression failures 0; EPB direction unavailable for all records |
| 07B PCAPNG-ANALYZER-V03-PORTABLE | PASS ограниченной приёмки: deployment/syntax, regression A/B, Analyze A/B, 3 отрицательных теста |
| 07B PCAPNG-DEPLOYMENT | PASS установки 17:59:55; запуск заблокирован Restricted, не повторять установку |
| 07B PCAPNG-PORTABLE-FIRST-RUN | PASS 18:01:01: RemoteSigned child, exit0, Restricted unchanged |
| 07B PCAPNG-ANALYZE-ACCEPTANCE | ABORTED 18:04:05: null stderr wrapper after successful A |
| 07B PCAPNG-ANALYZE-ACCEPTANCE-R2 | PASS 18:05:37–18:06:02+: T01/T02 exit0 exact numerical regression; T03–T05 exit1 expected; 5/5 |
| 07B PACKET AUDIT C–F | PASS: C/D/E/F2; F1 функционально прерван, захват принят ограниченно |
| 08 CRASH-TEST | PASS: Xray terminated, 37 blocked HTTPS probes, manual recovery |
| 09 REBOOT-TEST | PASS: SYSTEM startup probe, 6831 records, новый RDP |
| 10A EXTENDED-ACCEPTANCE | PASS испытанных сценариев: DoH/TCP853/UDP443, SMB/печать оператор PASS |
| 10 COMMIT-READY | PASS 20:10:47, последний rollback 20:08:46 |
| 10B PERMANENT-COMMIT | PASS: запуск 20:15:03, 9 rules, ON/OFF/ON, timer removed, recovery registered |

## Исторические причины и остаточные риски

- При строгой политике v1.3 после первоначальной работы Xray перестал устанавливать новые соединения; прямые UDP/53 к 8.8.8.8 обнаружены в DROP-журнале. Не доказано, что именно это единственная причина.
- В исследованном новом JSON orbita-blg было явное правило Google DNS DIRECT; в v1.4A изменено на PROXY. Нельзя считать старый BG-HOME-PILOT идентичным этому JSON.
- Happ обновился и профиль изменился одновременно; сравнение v1.3/v1.4A не изолирует влияние версии приложения.
- Use DNS from JSON=Off в успешном профиле v1.4A. Альтернативный DNS-вариант (Use DNS from JSON=On) пока не нужен; не путать его с пакетным экспериментом B (Happ ON, GPO OFF).
- Geo files damaged or missing в RU SMART BG HOME; профиль v1.4A не содержит явных geoip/geosite ссылок. Не исправлять чужой профиль во время опыта.
- SMB/печать подтверждены оператором, новый RDP и DHCP lease после reboot подтверждены. DHCP renew, discovery, настоящий QUIC, активный внешний IPv6 и независимый wire capture не испытаны. Не считать все устройства/режимы принятыми.

Пакетные результаты: A 411 записей, 211 TX по MAC, 66 non-LAN IPv4 (включая 17 DNS/53), B 948 записей, 389 TX по MAC: 260 LAN, 121 обычная VPN-запись + 8 LSOv2-кандидатов к VPN endpoint = 129 записей VPN, без обнаруженного прямого внешнего или LAN DNS/53 и без TX IPv6. Это не число wire-пакетов и не доказательство отсутствия всех утечек. Подробности и SHA-256 — [пакетный аудит](docs/operations/packet-security-audit.md).

Строгие C–F1/F2, 08/09/10A: 39768 записей, 29355 TX, LAN26171, VPN normal3078 + LSO95, ARP11, WAN IPv4/WAN DNS53/LAN DNS53/IPv6 TX 0. F1 сохранён как дополнительное доказательство с незавершённой функциональной проверкой. [Итог и SHA](docs/operations/permanent-acceptance.md). 

**Следующий шаг: эксплуатация.** Сверять факты read-only при обращениях; не повторять старые trial/commit, не изменять ACL/UAC без причины. При изменениях среды — целевой повтор приёмки с резервированием. Аварийное восстановление возвращает permissive, не является автоматическим watchdog. Резервные копии до/после установки и XML задач локально в permanent-commit; хеши в итоговой приёмке. Публичный переносимый установщик не испытан; исходные команды в чате.
