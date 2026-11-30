# TcpWire

Программа с открытым кодом (MIT), которая помогает игрокам соединяться друг с другом по TCP, если есть проблемы с UDP.

## Пример

0. Игроки договариваются про общий ключ, и каждый вводит у себя `key [ключ]`.
1. Один из игроков с выделенным ip объявляет себя хостом, вводя команду `host`. У него запущена игра или, допустим, TeamSpeak.
2. Другой игрок у себя вводит `connect 1.2.3.4` (это ip хоста).
3. Затем он вводит у себя `listen 9987` (порт TeamSpeak), затем в TS подключается к 127.0.0.1 (по сути к себе же).
4. Если теперь хост посмотрит ip того, кто подключился, то там будет 127.0.0.1.
5. Профит. Получается, что "TCP-провод" натянут через интернет, и через него проходит UDP-трафик.

## Download

[Releases](https://github.com/PulsarLink/TcpWire/releases)

## Code signing policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org). See the [code signing policy](CODE_SIGNING_POLICY.md).
