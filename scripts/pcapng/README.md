# PCAPNG Analyzer v0.3-P1

**Принят для ограниченного аудита на Windows PowerShell 5.1 по испытаниям 2026-12-01 18:01–18:06, затем применён к восьми строгим захватам C–F/08/09/10A.** Основа — предоставленный пользователем исходный блок v0.3 (1037 строк), реально прошедший A/B регрессию 2026-12-01 17:47:50. Адаптация сохраняет декодер и ожидаемые A/B результаты; добавляет локальную конфигурацию, режим Analyze, проверки и счётчики.

## Файлы и настройка

- [07-PCAPNG-ANALYZER-V03-PORTABLE.ps1](07-PCAPNG-ANALYZER-V03-PORTABLE.ps1) — PowerShell 5.1 read-only.
- [analyzer.example.json](analyzer.example.json) — нерабочая заготовка с документационными адресами.

На VPN-LAB-WIN-02 сохранить оба файла из одного проверенного коммита, скопировать JSON в analyzer.local.json рядом со скриптом, указать реальные HostName, EthernetAlias, LocalMAC, LocalIPv4, VpnEndpointIPv4 и LanPrefix (три октета с точкой, только /24). Проверить их по историческому захвату и текущему NIC. Локальный файл исключён правилом *.local.json. Не отправлять его в Git. Запускать сохранённый .ps1 в Windows PowerShell 5.1 на стенде от администратора; соблюдать ExecutionPolicy, не отключать её глобально. Скрипт проверяет идентичность NIC и контекст LSOv2/MTU 1500; не меняет настройки.

## Режимы

Regression: фиксированные A/B пути, SHA256, размеры и count из испытанного блока. Captures из JSON игнорируется. Требование: PCAPNG_ANALYZER_V03_PORTABLE_REGRESSION=PASS и REGRESSION_FAILURES=0. A 411/211 TX/LAN145/WAN66/DNS17, B 948/389 TX/LAN260/VPN121+8/WAN0.

Analyze: Captures из локального JSON. Для каждого нового захвата указать Name, абсолютный локальный Path внутри ProgramData/VPN-LAB-WIN-02/security-audit, Hash, Size в байтах, Count из отчёта экспорта. Не угадывать count/hash и не заменять их автоматически. Пример содержит метаданные сохранённого B для первого испытания Analyze. Нет A/B regression assertions и автоматического PASS безопасности; вывод SECURITY_CONCLUSION=MANUAL_REVIEW_REQUIRED. Проверить отчёты, классы, политику до/после и независимый захват. Максимальный размер PCAPNG 32 MiB из-за in-memory декодера; для больших захватов потребуется потоковая версия или отдельный анализатор.

## Ограничения

Little-endian PCAPNG, Ethernet, EPB, IPv4/IPv6 с ограниченным набором extensions, IPv4 LSOv2 candidates по проверенным признакам. Не полноценная реализация всех форматов и offload. EPB direction отсутствовало во всех 1359 A/B записях; направление по MAC не является независимым доказательством. OTHER может включать multicast/ARP и неизвестные направления. TXReview выделяет специальные/неразрешённые к автоматической классификации категории; WAN_IPv4 и DNS счётчики проверять отдельно. Класс VPN означает соответствие IP/порту, не доказательство PID. LAN не исключает прокси/DoH через доверенный хост. Нулевые ошибки декодирования не доказывают отсутствие утечки. Записи до аппаратной сегментации не эквивалентны wire frames. Вывод адресов и путей предназначен только для локального анализа, payload не печатается.

## Приёмка P1

1. Сверить SHA опубликованного скрипта и локальной копии, проверить синтаксис средствами PowerShell parser, затем Regression на A/B.
2. Analyze на B с теми же hash/size/count, сравнить итоговые показатели с Regression. Отдельно испытать неверный hash и несуществующий файл: должны завершиться ошибкой без ложного PASS.
3. Только после этого C–F (выполнены 2026-12-01) по [пакетному аудиту](../../docs/operations/packet-security-audit.md). Для C–F требуется новый временный rollback; анализатор не активирует Kill Switch и не проверяет его состояние.
4. Зафиксировать результаты и SHA коммита. Не изменять исходные capture.

Проверка публикации: статическая проверка преобразования, JSON, известных чувствительных данных и маркеров START/END. Позднее PowerShell parser errors0, runtime Regression A/B PASS, Analyze A/B exact numerical PASS, wrong SHA/missing file/wrong count rejected. Синтетические adversarial tests не выполнялись.

## Подтверждённое развёртывание

Коммит исходника a7481430274ce1ee7de3503f1d6c62542fccdc7e. Установленный script SHA256 C167A4629090F7B081DAA9349045DF709E72A2FC6AD2F56A9D1D21CCCB3B090E. Рабочий каталог %ProgramData%/VPN-LAB-WIN-02/tools/pcapng-v0.3-P1. Рабочий config остаётся Mode=Regression. Для Analyze создавать отдельные локальные копии и config, не перезаписывать рабочую установку; сверять SHA. На данном ПК все scopes policy Undefined, effective Restricted; после проверки hash оператор снял Zone.Identifier только с рабочей копии, запускал дочерний PowerShell с временным RemoteSigned, без изменения persistent policy. Не отключать политики организации. Приёмка R2 5/5, подробности в [пакетном аудите](../../docs/operations/packet-security-audit.md). Негативные тесты дали exit1 и ожидаемые ошибки. Сохранены локальные stdout/stderr/results.json; original captures/config/script unchanged. Повторять при смене кода или окружения. Режим Analyze всегда требует ручной оценки; не присваивать PASS безопасности по exit0.

## Последующее применение

C/D/E/F1/F2, crash, reboot и extended acceptance: 8 Analyze захватов, 39768 records, 29355 TX, integrity/exit0; все EPB direction unavailable, direct WAN IPv4/DNS53=0, TXReview0. F1 функционально прерван, F2 PASS. Исходный P1/config сохранены, локальные копии и config для Analyze использованы отдельно. Полные счётчики и SHA: [итоговая приёмка](../../docs/operations/permanent-acceptance.md). Не расширять вывод на неподдерживаемые форматы и независимый wire traffic.
