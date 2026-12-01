# Конфигурация Happ

Публичный [JSON шаблон](bg-home-lab-full-tun-v1.4A.example.json) воспроизводит структуру полученного orbita-blg, с изменением remarks и маршрута Google DNS. Адрес и авторизация/параметры REALITY заменены заглушками; это не рабочий профиль. Подставить оригинальные параметры локально из собственного профиля. Не отправлять заполненную копию в Git. Не менять исходную подписку.

Единственное функциональное изменение v1.4A: routing.rules последнего правила IP 8.8.8.8 port 53: outboundTag direct → proxy. 1.1.1.1 и SOCKS port53 и ранее proxy. Повтор Cloudflare DNS намеренно оставлен для чистоты опыта. Первым outbound остаётся proxy, остальные поля сохранены в структуре; избыточности и LAN routing рассматриваются после теста. Схема settings с полями address/id/port соответствует предоставленному экспортированному Happ JSON, а не автоматически проверенному vanilla Xray конфигу.

Настройки Happ для A: Use local DNS Off, Use DNS from JSON Off, Enable Resolve Server Off, sniffing On, Autostart Off, system proxy Off, TUN On, provider Xray TUN, Per-App System default. Не включать B одновременно с A. Без строгой GPO контрольный тест A успешен; строгий тест с GPO v1.4A-R2 прошёл ON/OFF/ON; откат PASS. Не менять JSON или Use DNS from JSON без новых оснований.


2026-12-01: на неизменном испытанном v1.4A профиле пройдены C–F, Xray crash, reboot и 10A, затем активирована постоянная GPO v1.4A-R2 (10B PASS). Happ config не изменялся при commit. Не импортировать заново шаблон поверх работающего профиля. [Границы приёмки](../docs/operations/permanent-acceptance.md).
