# Архитектура и инженерные решения

## Требования

1. Любой внешний пользовательский трафик только через рабочий Happ/Xray. При выключенном приложении, отсутствии туннеля, недоступном сервере или аварии — fail-closed.
2. LAN IPv4 /24, локальные принтеры и другие компьютеры доступны независимо от Happ. RDP из LAN сохраняется; без прямого WAN.
3. Не разрешать внешний DNS напрямую. Доступ по локальному IP — обязательный; DNS локальных имён и multicast отдельно проектировать. Локальные устройства доверенные; произвольный прокси внутри LAN может обойти ограничение.
4. Сохранить исходные правила Windows, предусмотреть независимый rollback. Не менять production-серверы и исходные подписки.
5. Результаты экспериментов отделять от предположений.

## Эволюция

- v1.2: PersistentStore, default outbound Block, исключения TUN/Xray/LAN/DHCP/RDP, ручное отключение старых allow. Отказ до изменений: 150 превратились в 164 (15 новых, 1 исчезло). Новые AppContainer/Windows-приложения могут создавать разрешения после активации.
- v1.3: Local Group Policy (PolicyStore localhost), отключение объединения локальных правил, все три профиля Outbound Block. Никакого отключения/удаления обычных правил. Локальная GPO была пуста, PC в WORKGROUP. GPO-проба и реальный откат подтверждены. Первоначальный VPN работал, повторное соединение неустойчиво; прямой HTTPS OFF блокировался.
- v1.4A: тот же Firewall, но отдельный Happ JSON с DNS 8.8.8.8:53 через proxy вместо direct. Изменены только маршрут и remarks; исходный профиль сохранён. Базовый тест без строгой политики PASS. Строгий повтор успешно выполнен с редакцией R2.
- v1.4A-R2: исправлена исключительно логика preflight gpsvc (проверка gpupdate exit 0 и исходной политики до/после). Девять правил неизменны. 2026-12-01 ON/OFF/ON и второй SYSTEM rollback PASS. Не доказано отсутствие всех видов утечек; по итогам последующих испытаний 07–10 и permanent commit 2026-12-01 конфигурация принята для испытанного стенда, активна постоянно. См. [итог](operations/permanent-acceptance.md).

## Матрица 9 правил

Все в Local Group Policy, Profile Any, Enabled True, группа VPN-LAB-WIN-02, префикс VPNLAB-KS-GPO-. Не применять произвольный Block для всего Ethernet: явный блок имеет приоритет над разрешениями.

| Суффикс | Направление | Действие | Фильтры |
|---|---|---|---|
| TUN | Out | Allow | InterfaceAlias happ-xray, Any |
| XRAY | Out | Allow | Ethernet 3, точный путь xray.exe, фиксированный VPN IPv4, TCP remote 443 |
| LAN | Out | Allow | Ethernet 3, только фактическая LAN IPv4 /24 |
| RDP-TCP | In | Allow | Ethernet 3, LAN /24, TCP local 3389, TermService |
| RDP-UDP | In | Allow | Ethernet 3, LAN /24, UDP local 3389, TermService |
| DHCP-OUT | Out | Allow | Ethernet 3, svchost.exe, Dhcp, UDP local 68 remote 67, gateway + 255.255.255.255 |
| DHCP-IN | In | Allow | Ethernet 3, svchost.exe, Dhcp, UDP local 68 remote 67, DHCP server |
| DNS-BLOCK-TCP | Out | Block | Ethernet 3, TCP remote 53 |
| DNS-BLOCK-UDP | Out | Block | Ethernet 3, UDP remote 53 |

Domain/Private/Public: Enabled True, DefaultInboundAction Block (существующая), DefaultOutboundAction Block, AllowLocalFirewallRules False, LogBlocked True. Применение правил до ограничений профиля. Проверить в ActiveStore источник Local Group Policy, 9 правил, отсутствие неожиданных enforced outbound allows. Это не исчерпывает все возможные WFP-фильтры.

## DNS и маршрутизация

Happ Advanced: Use local DNS Off, Use DNS from JSON Off (эксперимент A), Enable Resolve Server Off, sniffing On, Autostart Off, system proxy Off, TUN On, Xray TUN, Preferred IP IPv4, per-app System default, routing Server List Off, Allow connection from LAN Off. Для JSON приложение явно предупреждает, что обычные правила Happ routing не применяются; системный tunnel DNS может зависеть от настроек Happ. JSON: первым outbound proxy, затем direct и block; фиксированный endpoint TCP 443; DNS queryStrategy UseIPv4; DNS IP 1.1.1.1 (дублирован) и 8.8.8.8. Исходный DNS route 8.8.8.8 direct изменён на proxy. Нет отдельного LAN правила в JSON v1.4A: LAN доступ обеспечивается наблюдаемым системным connected route и Firewall; если захватывается TUN, потребуется отдельное исследование. Не менять это без нового технического основания.

## Остаточные риски

LAN allow разрешает любой порт внутри LAN (включая локальные прокси/DoH), DNS block только 53 физического Ethernet. Не является защитой от злонамеренного администратора, скомпрометированного приложения Xray или доверенного LAN-прокси. Входящие правила SMB/WSD/mDNS и IPv6 LAN не включены, автоматическое обнаружение не гарантировано. При выключении local rule merge исчезают и входящие разрешения, RDP/DHCP созданы отдельно; новая RDP-сессия после reboot подтверждена. Wi-Fi без явных allow; новые интерфейсы, WFP и AppContainer isolation требуют независимых измерений. DNS53/DoH, TCP853, тестовая UDP443 датаграмма, reconnect, Xray crash и загрузка после запуска служб испытаны; DHCP lease после boot получена. Active WAN IPv6, настоящий QUIC, DHCP renew, sleep/wake, смена интерфейсов, ранняя загрузка не испытаны. Не заявлять абсолютного отсутствия утечек.

## Наблюдение за трафиком и offload

Положительный контроль A и baseline B (Happ ON, GPO OFF) 2026-12-01 подтвердили пригодность Pktmon для наблюдения контрольных IPv4 TCP/UDP/DNS и ICMP на Intel I226-V component 109. B: 121 обычная TX-запись к VPN endpoint и ещё 8 IPv4 TCP записей к нему с Total Length=0, OriginalLength=1943, MTU=1500, LSOv2 enabled. Признаки согласуются с записью до аппаратной сегментации; не считать такие записи некорректными wire-пакетами или точным числом сегментов. LSO и checksum offload не отключались. Нет независимого захвата за пределами Windows; C–F, crash, boot и расширенный аудит завершены в испытанных сценариях; active WAN IPv6 не испытан. См. [пакетный аудит](operations/packet-security-audit.md).

## Постоянная эксплуатация

10B permanent commit: 9 правил без изменений, временный таймер удалён после smoke ON/OFF/ON, сохранены до/после WFW, GroupPolicy и XML задач. Ручная triggerless SYSTEM recovery зарегистрирована, фактически не запущена; [recovery](operations/recovery.md). Не изменять endpoint/TUN/NIC или версию клиента вслепую. Защита действует независимо от GUI Happ в испытанных условиях, не абсолютная гарантия для всех сетей/интерфейсов.
