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
| 07-GPO-TRIAL-V14A | актуальный второй строгий опыт | PENDING, вывода нет |

Публичная портируемая редакция скриптов (если добавлена) — реконструкция логики с параметрами среды, не дословный оригинал и не проверена на Windows. Перед исполнением локально проверить PowerShell синтаксис, заполнить параметры вне Git, подтвердить резервные копии, RDP/физический доступ и действующий rollback. Любой запуск, изменяющий Firewall, остаётся экспериментом, не production. Зелёный END обозначает завершение блока, не PASS.
