# Скрипты и версии

Исторические команды в исходном чате. Не использовать ранний 06-FAIL-CLOSED (v1.2, фиксированный счётчик 150) и не путать его с более поздним GPO v1.3. Старые команды не публикуются как готовые к выполнению.

| ID исходного чата | Назначение | Результат |
|---|---|---|
| 01-PREFLIGHT | инвентаризация Windows | PASS |
| 02-TUN-BASELINE | Happ OFF/ON | PASS |
| 03-FIREWALL-BACKUP | export WFW и аудит | PASS |
| 04-POLICY-CANDIDATE | hash, NIC, DHCP, endpoint, LAN/RDP | PASS |
| 05-ROLLBACK-PREFLIGHT | SYSTEM timed task | PASS |
| 06-INVENTORY-RECHECK | поиск добавленных/исчезнувших allow | PASS |
| 06-GPO-PREFLIGHT | localhost GPO store | PASS |
| 06-GPO-ROLLBACK-TEST | пробная запись/откат | PASS |
| 06-FAIL-CLOSED (GPO v1.3) | 9 правил и 10-min rollback | активация PASS, VPN устойчивость FAIL |
| 07-LEAK-TEST | HTTPS/без DNS/LAN/RDP | OFF PASS, ON FAIL |
| 07-TUN-DIAGNOSTICS | журнал DROP, Xray, routes | прямой DNS обнаружен |
| 07-ROLLBACK-VERIFY | фактический откат | PASS |
| 07-HAPP-PROFILE-AUDIT | попытка получить runtime JSON | файл не найден |
| 07-JSON-BASELINE | исходный и v1.4A JSON без строгой GPO | PASS |
| 07-TRIAL-RESET | удалить завершённую задачу | PASS; повторный запуск task absent |
| 07-GPO-TRIAL-V14A | устаревшая проверка gpsvc | ABORTED до изменений |
| 07-GPSVC-PREFLIGHT | RPC trigger и gpupdate | PASS |
| 07-GPO-TRIAL-V14A-R2 | исправленный второй строгий опыт | PASS |
| 07-LEAK-TEST-R2 | ON/OFF/ON | PASS ограниченного сценария |
| 07-ROLLBACK-VERIFY-R2 | второй откат | PASS после таймера |
| 07-PKTMON-PREFLIGHT | Pktmon, NIC mapping, capture availability | PASS |
| 07-CAPTURE-POSITIVE-CONTROL | A, direct HTTPS/DNS/ICMP | ABORTED TUN Up; повтор PASS |
| 07-POSITIVE-CONTROL-READY | TUN OFF/Xray absent | PASS |
| 07-PCAPNG-ANALYZER-V01 | integrity + IPv4 control flows | PASS |
| 07-CAPTURE-HAPP-BASELINE | B, Happ ON / KS OFF | PASS захвата |
| 07-PCAPNG-ANALYZER-V02 | A/B, IPv4/IPv6 classes | PASS регрессии; 8 TX review |
| 07-PCAPNG-OFFLOAD-DIAGNOSTICS | 8 IPv4 records | PASS: все 8 LSOv2 candidates к VPN |
| 07-PCAPNG-ANALYZER-V03 | интеграция LSOv2 и регрессия | PASS A/B 17:47:50 |
| 07-PCAPNG-ANALYZER-V03-PORTABLE | самостоятельный v0.3-P1 | PASS ограниченной приёмки |
| 07-PCAPNG-DEPLOYMENT | install/hash/parser | PASS установки, запуск blocked Restricted |
| 07-PCAPNG-PORTABLE-FIRST-RUN | RemoteSigned child regression | PASS |
| 07-PCAPNG-ANALYZE-ACCEPTANCE | first wrapper | ABORTED null stderr after A |
| 07-PCAPNG-ANALYZE-ACCEPTANCE-R2 | Analyze A/B + negatives | PASS 5/5 |
| 07-EXPERIMENT-C-READY | preflight | PASS |
| 07-EXPERIMENT-C-STRICT-CAPTURE | строгий захват ON | PASS |
| 07-EXPERIMENT-D | OFF | PASS |
| 07-EXPERIMENT-E-F | повтор ON и переходы | E PASS, F deferred |
| 07-EXPERIMENT-F-TRANSITIONS | первый transition cycle | ABORTED: VPN readiness; ETL сохранён |
| 07-EXPERIMENT-F-R2 | анализ F1, повтор F2 | PASS F2 |
| 08-XRAY-CRASH-TEST | принудительное завершение Xray | PASS |
| 09-REBOOT-TRIAL / VERIFY / ANALYZE | startup SYSTEM probe и capture | PASS после фактического reboot; первый VERIFY до trial не подтвердил новую загрузку |
| 10-FINAL-ACCEPTANCE | расширенные сетевые пробы | PASS, оператор SMB/печать PASS |
| 10-COMMIT-READY | baseline и последний rollback | PASS |
| 10-PERMANENT-COMMIT | постоянная установка и recovery | PASS, временный таймер удалён |

Публичная портируемая редакция скриптов (если добавлена) — реконструкция логики с параметрами среды, не дословный оригинал и не проверена на Windows. Перед исполнением локально проверить PowerShell синтаксис, заполнить параметры вне Git, подтвердить резервные копии, RDP/физический доступ и действующий rollback. Любой повторный запуск публичного кандидата, изменяющего Firewall, остаётся экспериментом, не production. Постоянный Kill Switch уже установлен оригинальным блоком из чата; не запускать trial/commit поверх него. Зелёный END обозначает завершение блока, не PASS.

## Портируемые исходники (кандидаты, НЕ испытаны после переноса)

- [07-GPO-TRIAL-V14A-R2-PORTABLE.ps1](07-GPO-TRIAL-V14A-R2-PORTABLE.ps1) — актуальная параметризованная реконструкция R2, 9 правил, таймер 10 минут, embedded SYSTEM rollback. НЕ запускать без локального ревью. Изменяет Firewall. [Старая редакция](07-GPO-TRIAL-V14A-PORTABLE.ps1) оставлена в истории, не использовать.
- [07-LEAK-TEST-PORTABLE.ps1](07-LEAK-TEST-PORTABLE.ps1) — диагностический ON/OFF/ON, сообщает коды curl и проверяет строгий режим до и после.
- [07-ROLLBACK-VERIFY-PORTABLE.ps1](07-ROLLBACK-VERIFY-PORTABLE.ps1) — read-only проверка отката и задач. Путь последнего каталога — кандидат, обязательно сверить с конкретным опытом.
- [settings.example.json](settings.example.json) — документационные IP и выключенное разрешение на запуск. Скопировать локально в settings.local.json, указать реальные параметры (из исходного чата/на ПК), проверить ACL. AuthorizeTemporaryTrial=true устанавливать только для согласованного эксперимента. Не коммитить локальный файл.

Скрипты предназначены для Windows PowerShell 5.1 от администратора на VPN-LAB-WIN-02. В публичной копии изменены загрузка параметров, вывод и часть защитных проверок; это не дословные испытанные версии. В частности, проверка профиля Happ остаётся ручной, LAN CIDR и IP должны быть проверены оператором, а отсутствие неожиданного WFP разрешения не гарантировано. Код не исполнялся в этой сессии, синтаксис не проверялся реальным PowerShell. Не подменять им автоматически испытанный оригинальный блок 07-GPO-TRIAL-V14A-R2 из чата. При неудаче не расширять Firewall произвольными allow.

## Пакетный аудит

Испытанные блоки Pktmon и анализаторов v0.1/v0.2/offload diagnostics находятся в исходном чате; публичные исходники исторических capture/v0.1/v0.2/offload блоков пока не перенесены. [Спецификация и регрессионные результаты](../docs/operations/packet-security-audit.md) фиксируют PASS оригинального v0.3. [Портируемый v0.3-P1](pcapng/README.md) опубликован и принят для ограниченного аудита (Windows regression/Analyze A/B + 3 negative tests PASS). Использовать текущие параметры NIC/endpoint локально, не переносить IP/MAC/host или raw evidence в Git. Отдельно проверять Pktmon Component ID при каждом захвате.

## Эксплуатационные команды

Полный испытанный оригинал 10-PERMANENT-COMMIT, C–F, crash, reboot и 10A находится в исходном чате; публичная параметризованная редакция этих управляющих блоков не опубликована и не принята как installer. Пошаговый фактический порядок установки и критерии — [итог](../docs/operations/permanent-acceptance.md), процедура ручного аварийного восстановления — [recovery](../docs/operations/recovery.md). Не запускать recovery без решения оператора. При нормальной эксплуатации скрипты не нужны; изменение среды требует целевого повторного теста. P1 успешно проанализировал восемь строгих захватов, не выдаёт автоматического PASS безопасности.
