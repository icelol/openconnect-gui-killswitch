# Принтеры и другие устройства дома

[English version below](#printers-and-other-devices-at-home)

Пока стоит блокировка, закрыто всё, что рядом: домашний принтер, телевизор, папка на
другом компьютере. Для домашней сети это можно разрешить: **Настройки приложения →
Локальная сеть → «Разрешить принтеры и другие устройства в этой сети»**, затем
**«Сохранить»**. Пароль администратора не нужен. Без вашего разрешения не открыто ничего.

Разрешение действует при любой включённой блокировке («Всегда» и «Вне офиса»), с VPN и
без него, но только в той сети, где вы его дали. В другой сети, даже с такими же
номерами адресов, устройства закрыты. Файл `office.json` для этого не нужен. Если на
компьютере несколько учётных записей, разрешение одно на всех: дать и забрать его может
каждый, кто управляет программой.

Под флажком названо подключение, к сети которого он относится: «Сейчас это сеть
подключения «Wi-Fi»». Если компьютер оказался в другой сети, пока открыты настройки,
флажок возвращается в прежнее положение, и об этом написано. Служба принимает флажок только
для той сети, которую показала страница: поставленный в одной сети не сработает в следующей.

## Что открыто и что нет

| Открыто | Закрыто |
| --- | --- |
| Соединения с этого компьютера к адресам своей сети: печать, сканирование, общие папки, телевизор, `ping` | Интернет без VPN |
| Поиск устройств: mDNS (AirPrint, Bonjour), SSDP, WS-Discovery, и ответы на него | Роутер и то, что включено в него по USB: через него можно было бы обойти VPN |
| | Серверы имён на любом устройстве: порты 53 и 853 |
| | Подключения к этому компьютеру из сети |
| | IPv6: принтер отвечает и по IPv4 |

Другие компьютеры в этой сети увидят ваш в поиске устройств: на вопрос mDNS он отвечает
своим именем. Ответы на поиск узнаются по порту, с которого приходят, поэтому устройство в
разрешённой сети может послать такой пакет и без вопроса. Разрешайте только свою сеть.

## Адреса компании остаются закрыты

Дома и в компании адреса бывают одинаковые: `192.168.1.10` может оказаться и принтером в
квартире, и сервером на работе. К адресу своей сети компьютер обращается напрямую, мимо
VPN, поэтому с разрешёнными устройствами запрос к такому серверу ушёл бы домашнему
устройству. Чтобы этого не было:

- Сеть, адреса которой пересекаются с диапазонами `networks` из
  [office.json](office-mode.md#все-поля-officejson), разрешить нельзя. Если её разрешили
  раньше, чем появился такой файл, устройства в ней закрыты.
- Пока VPN подключён, устройства закрыты, если VPN-сервер сам называет сеть с такими же
  адресами, как дома: маршрут к ней или диапазон адреса, который он выдал компьютеру.
  Причина написана под флажком. После отключения VPN устройства снова открыты, разрешать
  сеть заново не нужно.
- Если VPN забирает весь трафик и ни одной сети по отдельности не называет, устройства
  остаются открыты: для этого разрешение и нужно. Программа тогда не знает, какие адреса у
  компании. Запрос на адрес из домашнего диапазона уйдёт в домашнюю сеть, а сервер компании
  с таким адресом из этой сети недоступен. Администратор закрывает это полем `networks`.
- К каким сетям вёл VPN, программа помнит только до его отключения. Без `networks` в файле
  адреса домашнего диапазона после этого снова считаются домашними.

## Почему сеть нельзя разрешить

Программа узнаёт сеть по адресу роутера вместе с его аппаратным адресом и по диапазону
адресов сети. Переключатель не нажимается и причина написана под ним, если:

- роутер не назвал себя или его нет;
- у роутера общий адрес пары (VRRP, HSRP, GLBP, FortiGate): такой же бывает в других сетях;
- роутер сам придумал себе аппаратный адрес: так делают телефон и компьютер, которые раздают
  интернет, и виртуальные машины. В следующий раз адрес будет другим или таким же, как в
  чужой сети, поэтому и офис за таким роутером не запоминается;
- у устройств адреса из интернета, а не домашние (`10…`, `172.16…`–`172.31…`, `192.168…`);
- сеть больше, чем `/16`;
- адреса сети пересекаются с [адресами компании](#адреса-компании-остаются-закрыты);
- уже разрешено 32 сети.

Если тот же роутер стал выдавать другой диапазон адресов, например больший, для программы
это другая сеть: устройства закрыты, пока вы не поставите флажок заново. Новое разрешение
заменяет прежнее для этого роутера.

Там же видно, сколько сетей разрешено, а **«Забыть все»** закрывает их сразу.

## Если принтер не виден

- Проверьте, что флажок стоит в этой сети: после замены роутера, и если роутер стал выдавать
  другой диапазон адресов, она для программы новая.
- Подключён VPN, и он ведёт к таким же адресам, как дома: под флажком это написано. Без VPN
  принтер доступен.
- Принтер включён в роутер по USB или стоит в гостевой сети: такой не откроется.
- Адрес принтера должен быть из той же сети. Печать по имени, которое знает только роутер
  (`printer.lan`), не работает: добавьте принтер по адресу или через поиск.
- В Windows поиск устройств закрывает ещё и сам брандмауэр Windows, если сеть отмечена как
  общедоступная.

## Для администратора

`"localNetwork": false` в [office.json](office-mode.md#все-поля-officejson) убирает эту
страницу из настроек и закрывает устройства, которые уже были разрешены. Без поля и без
файла сотрудник решает сам.

Диапазоны `networks` из того же файла служба считает адресами компании: в сети с такими
адресами устройства не открываются, с VPN и без него. Впишите туда сети, серверы которых
не должны отвечать «из квартиры». Диапазон, который стоит у сотрудников дома (например,
`192.168.0.0/16`), отключает там разрешение совсем. Сети, которые называет сам VPN-сервер
(маршруты OpenConnect, селекторы трафика IKEv2, не больше 2048), служба учитывает только
пока туннель поднят; маршрут по умолчанию и его половины `0.0.0.0/1` и `128.0.0.0/1` сетью
компании не считаются. Список, который служба не смогла разобрать, закрывает устройства на
время соединения.

Список лежит у службы, в `local-networks.json`: в macOS —
`/Library/Application Support/OpenConnect-GUI-KillSwitch`, в Windows —
`%ProgramData%\OpenConnect-GUI-KillSwitch`. В нём для каждой сети адрес роутера, его
аппаратный адрес и диапазон адресов. Он один на компьютер и удаляется вместе с программой.
Что открыто сейчас, пишет журнал службы: `Local network: devices allowed in …`; что
разрешено, но закрыто из-за адресов компании или VPN:
`Local network: allowed, but the addresses are those of the company, closed: …`.

---

# Printers and other devices at home

While the block is on everything nearby is closed: the printer at home, a television, a
folder on another computer. For the network at home this can be allowed: **Application
settings → Local network → "Allow printers and other devices on this network"**, then
**"Save"**. No administrator password is needed. Nothing is open unless you allow it.

It holds with any block that is on ("Always" and "Outside the office"), with the VPN and
without, but only in the network where you allowed it. In another one the devices are
closed, even if its addresses have the same numbers. No `office.json` is needed. With
several accounts on the computer there is one permission for all of them: everybody who
controls the program can give it and take it back.

Under the box the page names the connection whose network the tick is for: "Now this is the
network of the connection “Wi-Fi”". If the computer gets into another network while the
settings are open, the box goes back to what it was, and the page says so. The service takes
a tick only for the network the page has shown: one made in one network does nothing in the
next.

## What is open and what is not

| Open | Closed |
| --- | --- |
| Connections from this computer to addresses of its own network: printing, scanning, shared folders, a television, `ping` | The internet without VPN |
| Looking for devices: mDNS (AirPrint, Bonjour), SSDP, WS-Discovery, and the answers | The router and what is attached to it by USB: it could be a way around the VPN |
| | Name servers on any device: ports 53 and 853 |
| | Connections from the network to this computer |
| | IPv6: a printer answers over IPv4 as well |

Other computers in that network see yours when they look for devices: it answers a question
of mDNS with its name. Answers are told by the port they come from, so a device in an
allowed network can send such a packet without having been asked. Allow only your own network.

## Addresses of the company stay closed

A home and a company may use the same addresses: `192.168.1.10` can be a printer in a flat
and a server at work. The computer reaches an address of its own network directly, past the
VPN, so with the devices allowed a request for that server would go to the device at home.
To keep that from happening:

- A network whose addresses overlap the ranges of `networks` in
  [office.json](office-mode.md#all-fields-of-officejson) cannot be allowed. If it was allowed
  before such a file came, its devices are closed.
- While the VPN is connected the devices are closed if the VPN server itself names a network
  with the same addresses as at home: a route to it, or the range of the address it gave
  the computer. The reason stands under the box. When the VPN is disconnected the devices
  are open again; the network need not be allowed anew.
- If the VPN takes all traffic and names no network of its own, the devices stay open: that
  is what the permission is for. The program does not know then which addresses are the
  company's. A request for an address of the home range goes to the network at home, and a
  server of the company with such an address cannot be reached from that network. An
  administrator closes this with `networks`.
- The program remembers what a VPN led to only until it is disconnected. Without `networks`
  in the file the addresses of the home range count as those of the home again after that.

## Why a network cannot be allowed

The program knows a network by the address of its router together with the hardware
address, and by the range of its addresses. The box cannot be ticked, and the reason stands
under it, when

- the router did not say who it is, or there is none;
- the router has the shared address of a pair (VRRP, HSRP, GLBP, FortiGate): other networks have the same one;
- the router made up its own hardware address: a phone or a computer that shares its
  connection does that, and so do virtual machines. The next time the address is another
  one, or the same as in somebody else's network; the office is not remembered behind such
  a router either;
- the devices have addresses of the internet and not those of a home (`10…`, `172.16…` to `172.31…`, `192.168…`);
- the network is larger than `/16`;
- its addresses overlap the [addresses of the company](#addresses-of-the-company-stay-closed);
- 32 networks are allowed already.

If the same router begins to hand out another range of addresses, a larger one for example,
it is another network to the program: the devices are closed until you tick the box again.
The new permission takes the place of the old one for that router.

The same page says how many networks are allowed, and **"Forget all"** closes them at once.

## If the printer is not found

- See that the box is ticked in this network: with a new router, or when the router hands out
  another range of addresses, it is a new one to the program.
- The VPN is connected and leads to the same addresses as at home: the page says so under the
  box. Without the VPN the printer can be reached.
- The printer is attached to the router by USB, or is in a guest network: that one stays closed.
- The address of the printer has to be in the same network. Printing by a name that only
  the router knows (`printer.lan`) does not work: add the printer by its address or by searching.
- In Windows its own firewall also keeps devices from being found while the network is
  marked as public.

## For administrators

`"localNetwork": false` in [office.json](office-mode.md#all-fields-of-officejson) takes the
page out of the settings and closes devices that were allowed before. Without the field and
without the file the person decides.

The ranges of `networks` in the same file are the addresses of the company to the service:
in a network with such addresses no devices are opened, with the VPN and without. Name the
networks there whose servers must never be answered "from a flat". A range that people have
at home (`192.168.0.0/16`, for example) switches the permission off there altogether. The
networks a VPN server names itself (the routes of OpenConnect, the traffic selectors of
IKEv2, 2048 at most) count only while the tunnel is up; the default route and its halves
`0.0.0.0/1` and `128.0.0.0/1` are no network of the company. A list the service cannot read
closes the devices for the time of the connection.

The service keeps the list in `local-networks.json`: on macOS in
`/Library/Application Support/OpenConnect-GUI-KillSwitch`, on Windows in
`%ProgramData%\OpenConnect-GUI-KillSwitch`. It holds the address of the router, its hardware
address and the range of addresses for every network. There is one for the computer, and it
goes with the program. The log of the service says what is open:
`Local network: devices allowed in …`, and what is allowed but closed because of the
addresses of the company or of the VPN:
`Local network: allowed, but the addresses are those of the company, closed: …`.
