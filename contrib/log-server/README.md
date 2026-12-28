# Сервер журналов

[English version below](#log-server)

OpenConnect Kill Switch умеет отправлять журнал своей службы на сервер компании:
через VPN, через минуту после подключения и потом каждые два часа. Отправку включает
администратор, полем `logs` в `office.json`; без него программа никуда ничего не
отправляет. В этой папке сервер, который эти журналы принимает и раскладывает по
файлам: один файл Python без зависимостей. Как включить отправку на ноутбуках и что
именно уходит, рассказано в [docs/office-mode.md](../../docs/office-mode.md#журнал-службы-на-сервере-компании).

## Что получается на сервере

```
/var/lib/vpn-logs/
    anna/                        логин VPN
        anna-macbook/            компьютер
            2026-12-25.log       журнал службы, текст
            2026-12-25.jsonl     записи, по одной в строке
    no-user/                     если логина нет или office.json не велит его называть
        pc-7/
    .ids/2026-12-25              номера принятых отправок
```

Файл `.log` читается глазами и ищется обычным `grep`. Перед строками каждой отправки
стоит строка сервера: когда отправка пришла, с какого адреса, её номер и место в
журнале ноутбука.

```
=== 2026-12-25T12:00:00+00:00 10.20.200.7 upload 00000000000000000000000000000001 from 4096 skipped 0 ===
```

В файле `.jsonl` каждая строка — один объект JSON. Запись `upload` — сама отправка:
версия программы, система, компьютер, логин, шлюз, адрес в туннеле. Запись `session`
— одна попытка подключения, запись `journal` — одна запись журнала режима «Вне офиса».
В каждой записи есть время получения и адрес, с которого она пришла.

```
{"record":"session","received":"2026-12-25T12:00:00+00:00","address":"10.20.200.7","id":"00000000000000000000000000000001","session":{"gateway":"vpn.example.com","way":"ikev2","lost":0}}
```

```sh
grep -r 'certificate' /var/lib/vpn-logs/anna/
grep -h '^{"record":"session"' /var/lib/vpn-logs/anna/*/2026-12-25.jsonl | jq .session
```

Имена папок — только строчные латинские буквы, цифры и `. _ @ -`, не длиннее 64
знаков. Любой другой знак в логине или имени компьютера заменяется на `_`, и к имени
добавляется короткий хвост, чтобы два разных имени не попали в одну папку. Настоящее
имя есть в записи `upload`.

## Что понадобится

- Сервер с Linux во внутренней сети, до которого VPN-клиенты достают через туннель.
  Хватит самой маленькой виртуальной машины.
- Python 3.8 или новее. Ставить больше ничего не нужно.
- Порт 8514 (TCP), открытый с адресов VPN-клиентов.
- Имя сервера во внутреннем DNS: ноутбук спрашивает его у DNS-серверов, которые
  назвал VPN.
- Место на диске: без настройки сервер займёт не больше 10 ГБ.

## Три шага

### 1. Сделать сертификат

Подойдёт сертификат на имя сервера от центра сертификации, которому ноутбуки верят.
Связку ключей macOS программа не видит: серверу с сертификатом своего центра компании
на Mac нужен ключ в `office.json`.
Проще сделать свой и вписать его ключ в `office.json`: тогда ноутбуки смотрят только
на ключ. Один раз, в этой папке (нужна программа `openssl`):

```sh
sh make-key.sh
```

Появятся файлы `logs.key` и `logs.crt`, а на экране — строка для `office.json`:

```
For office.json:
  "keys": ["5f0c…"]
```

Файл `logs.key` секретный, его место только на этом сервере. Не берите ключ другого
сервиса. Готовые файлы скрипт не перезаписывает.

### 2. Запустить сервер

**Для пробы**, без прав администратора:

```sh
python3 log_server.py --dir ./vpn-logs --cert logs.crt --key logs.key \
    --listen 10.20.0.7:8514 --allow 10.20.200.0/22
```

`--listen` — адрес этого сервера, `--allow` — адреса, которые VPN выдаёт клиентам:
отправки принимаются только с них. Сервер напечатает ключ своего сертификата, тот же,
что и скрипт, а потом по строке на каждую принятую отправку. Остановить — Ctrl+C.

```
Taking logs on https://10.20.0.7:8514 with the key 5f0c…
```

**Для постоянной работы** — служба systemd под отдельным пользователем без прав.
Шаги записаны в начале файла [vpn-log-server.service](vpn-log-server.service):
завести пользователя, скопировать файлы, поправить строку с пометкой `CHANGE`,
включить службу. От имени root сервер не запускается.

**За nginx.** Если на сервере уже работает nginx с сертификатом, сервер журналов
можно поставить за ним: nginx отвечает ноутбукам по HTTPS, а `log_server.py` слушает
только `127.0.0.1`. Пример — [nginx-logs.conf](nginx-logs.conf). Серверу нужен параметр
`--real-ip-header X-Real-IP`, иначе все ноутбуки будут для него одним адресом. Без
`--cert` и `--key` сервер слушает только адреса этого же компьютера.

### 3. Вписать сервер в office.json

```json
"logs": {"url": "https://logs.example.com:8514/", "keys": ["5f0c…"], "everyHours": 2, "user": true}
```

`keys` — ключ, который напечатали скрипт и сервер; с сертификатом от центра
сертификации это поле не нужно. `"user": false` — не называть логин: тогда журналы
лежат в `no-user` по компьютерам. Путь в адресе может быть любым. Остальное про поле
`logs` — в [docs/office-mode.md](../../docs/office-mode.md#журнал-службы-на-сервере-компании).

## Проверить

Жив ли сервер (подойдёт и для мониторинга):

```sh
curl -k https://10.20.0.7:8514/health
```

```
{"ok": true}
```

Ответ `{"ok": false}` со статусом 503 значит, что в папку нельзя писать.

Отправка, сделанная руками, с компьютера, адрес которого есть в `--allow`:

```sh
curl -k -H 'Content-Type: application/json' --data-binary '{"schema":1,"id":"00000000000000000000000000000001","installation":"00000000000000000000000000000002","computer":"test","user":"test","log":{"text":"hello\n"}}' https://10.20.0.7:8514/
```

```
{"stored": true, "known": false}
```

В папке появится `test/test/` с сегодняшними файлами. Та же команда ещё раз ответит
`{"stored": true, "known": true}` и ничего не допишет: отправка с тем же номером
хранится один раз. Папку `test` потом удалите.

С адреса, которого нет в `--allow`, сервер не отвечает совсем: соединение закрывается.

## Сколько места и как долго

| Параметр | Что он ограничивает |
| --- | --- |
| `--days N` | Файлы старше стольких дней удаляются (без настройки 30). Проверка при запуске и раз в час |
| `--quota-user MB` | Мегабайты на одного пользователя (200). Когда они кончаются, удаляются его самые старые файлы |
| `--quota-total MB` | Мегабайты на всю папку (10240). Когда они кончаются, удаляются самые старые файлы, а при наплыве — файлы тех, кто прибавил больше всех |
| `--files N` | Файлов во всей папке (200000). Когда их столько, то же самое |
| `--daily-installation MB` | Мегабайты, которые за сутки прибавляет одна установка программы (32) |
| `--daily-address MB` | Мегабайты, которые за сутки прибавляются с одного адреса (64). Сеть IPv6 `/64` считается одним адресом |

**Квоты.** Место для новой отправки освобождают старые файлы. Если пользователь за один
день занял всю свою квоту, файл этого дня начинается заново. Без логина (`"user": false`
или VPN пускает по сертификату) квота пользователя считается на каждый компьютер.

Когда полна вся папка, удаляются самые старые файлы, чьи бы они ни были. Наплыв — другое
дело: если со вчерашнего дня прибавилось больше восьмой части папки, самый старый свой файл
отдаёт тот, кто прибавил больше всех; отданное вычитается, и следующий файл отдаёт тот, кто
впереди теперь, пока лишнее не кончится.

**Мегабайты за сутки** считаются такими, какими они ложатся в файлы, и каждый новый
файл стоит ещё 50 КБ. Использованное возвращается равномерно: через сутки свободно всё.
Лишняя отправка получает ответ 503, и её строки остаются на ноутбуке до следующего раза.
Обычному ноутбуку хватает 7 МБ в сутки, даже если он каждые два часа отправляет самое
большее, что может: 512 КиБ журнала.

Сервер считает и удаляет только свои файлы: `ГГГГ-ММ-ДД.log` и `ГГГГ-ММ-ДД.jsonl` в
папках компьютеров и списки в `.ids`. Всё остальное в папке он не трогает и по
ссылкам никуда не ходит.

## Что сервер не примет

| Что | Предел | Что слышит ноутбук |
| --- | --- | --- |
| Тело запроса | 256 КиБ | 413 |
| Оно же после распаковки | 1 МиБ | 413 |
| Заголовки запроса | 8 КиБ | 431 |
| Одно соединение, от первого до последнего байта | 30 секунд | Соединение закрывается |
| Соединений с одного адреса сразу | 4, `--connections-address N`; всего у сервера 64 места | Лишние закрываются |
| Отправок одной установки за 10 минут | 6, `--rate-installation N` | 503 и `Retry-After` |
| Отправок с одного адреса за 10 минут | 120, `--rate-address N` | 503 и `Retry-After` |
| Попыток подключения в одной отправке | 100 | Лишние, самые старые, не записываются |
| Записей журнала офиса в одной отправке | 2000 | То же; сколько пропало, сказано в записи `upload`, поле `dropped` |

Что программа делает с ответом:

| Ответ | Когда | Что делает программа |
| --- | --- | --- |
| 200 | Отправка записана или уже была записана раньше | Следующая отправка начинается за этой |
| 400 | Это не JSON, не та `schema`, нет `id` или `installation` | Больше эту часть не отправляет |
| 404 | `GET` чего-то кроме `/health` | — |
| 405 | Не `POST` и не `GET` | — |
| 411 | Нет `Content-Length` | Больше эту часть не отправляет |
| 413 | Слишком много | Отправляет вдвое меньше, самое новое |
| 415 | `Content-Type` не `application/json` или `Content-Encoding` не `deflate` | Больше эту часть не отправляет |
| 431 | Слишком длинные заголовки | Больше эту часть не отправляет |
| 500 | Записать не удалось: кончилось место, нет прав на папку | Оставляет у себя и пробует ещё раз через 10 минут |
| 503 | Слишком часто или слишком много за сутки | Оставляет у себя и пробует ещё раз |

Лишние отправки получают 503, а не 429: то, от чего сервер отказался с кодом 4xx,
программа больше не отправляет, а эти строки ещё пригодятся.

### Если все ноутбуки приходят с одного адреса

Некоторые шлюзы VPN показывают всех своих клиентов под одним адресом. Для сервера это
один отправитель, и пределы на адрес надо умножить на число ноутбуков:

| Параметр | Сколько поставить |
| --- | --- |
| `--rate-address` | Вдвое больше, чем ноутбуков: утром все подключаются почти сразу, а отправка, на которую не дошёл ответ, приходит ещё раз |
| `--daily-address` | 7 МБ на ноутбук. Настоящие ноутбуки отправляют намного меньше: посмотрите через неделю, сколько папка прибавляет за сутки, и поставьте вдвое больше этого |
| `--connections-address` | 48: остальные места сервера останутся для проверки `/health`. За nginx этот предел не действует |

Для 200 ноутбуков: `--rate-address 400 --daily-address 1400 --connections-address 48`.

С такими числами папка в 10 ГБ может заполниться за неделю. Чтобы журналы лежали 30 дней,
`--quota-total` должно быть в 30 раз больше того, что папка прибавляет за сутки.

## От чего пределы защищают, а от чего нет

Защищают:

- **Диск сервера.** Папка не занимает больше `--quota-total`, что бы ни присылали.
- **От сломанного ноутбука.** Если программа на нём пишет журнал без конца, дальше
  `--daily-installation` он не продвинется.
- **Журналы остальных от одного отправителя.** С одного адреса за 30 дней прибавляется
  не больше 2 ГБ из 10, под какими бы именами он ни писал. Так остаётся, пока
  `--daily-address`, умноженное на `--days`, намного меньше `--quota-total`.
- **От наплыва.** Сколько бы ни прислали, в полной папке новое занимает место старого не
  больше чем на восьмую часть папки за два дня. Остальное место освобождают те, кто за эти
  дни прибавил больше всех.

Не защищают:

- **Человека от того, кто пишет под его логином.** Логин и номер установки называет
  отправитель. `--quota-user` бережёт место остальных, а не журналы этого человека:
  с одного адреса их можно вытеснить за четыре дня. Кто это сделал, видно по адресу в
  каждой записи.
- **От многих отправителей сразу.** С шести адресов папку можно заполнить за месяц. Тогда
  старые файлы честных пользователей удаляются раньше, чем через 30 дней. А с
  шестнадцати можно занять все 64 места, и остальные будут ждать.
- **Соседей по адресу друг от друга.** Если все ноутбуки приходят с одного адреса, один
  отправитель может занять всё, что дано этому адресу, и мегабайты, и места. Отправки
  остальных тогда ждут на ноутбуках, а самые старые строки в них уступают место новым.
- **После перезапуска.** Сколько кто отправил за сутки и за 10 минут, сервер помнит, пока
  работает.

Журналы, которые нельзя потерять, каждый день копируйте на другой компьютер.

## Все параметры

| Параметр | Что это |
| --- | --- |
| `--dir FOLDER` | Папка с журналами. Если её нет, сервер её создаст |
| `--cert FILE` | Сертификат для HTTPS. Без него — обычный HTTP, только для nginx на этом же компьютере |
| `--key FILE` | Секретный ключ сертификата |
| `--listen ADDRESS:PORT` | Где отвечать; можно повторять. Без настройки `0.0.0.0:8514` с сертификатом и `127.0.0.1:8514` без него |
| `--allow RANGE` | Принимать только с этих адресов; можно повторять |
| `--deny RANGE` | С этих не принимать никогда; сильнее, чем `--allow` |
| `--real-ip-header NAME` | Заголовок, в котором nginx на этом же компьютере называет адрес ноутбука |

## Что в журналах и кто их видит

- В журналах есть логины, имена компьютеров, адреса и время подключений. Паролей,
  ответов на вопросы при входе и ключей там нет: программа убирает их до отправки.
- Файлы может читать пользователь, под которым работает сервер, и его группа. Чтобы
  дать человеку доступ к журналам, добавьте его в эту группу.
- Логин называет сам ноутбук, сервер его не проверяет. Адрес, с которого пришла
  отправка, сервер видит сам.

## Чего делать нельзя

- **Открывать сервер в интернет или офисным сетям.** Журналы приходят только через
  VPN, поэтому в `--allow` должны быть только адреса VPN-клиентов. Кто может
  отправить запрос, может написать что угодно под любым именем.
- **Запускать от root.** Серверу не нужны права, и он откажется.
- **Класть в папку с журналами что-то своё** с именами вроде `2026-12-25.log`: сервер
  сочтёт такой файл своим и когда-нибудь удалит.
- **Пускать журналы без HTTPS** дальше одного компьютера. Сервер без сертификата
  другие адреса и не слушает.

---

# Log server

OpenConnect Kill Switch can send the log of its service to a server of the company:
through the VPN, a minute after it has connected and then every two hours. An
administrator switches this on with the field `logs` in `office.json`; without it the
program sends nothing anywhere. This folder has the server that takes these logs and
sorts them into files: one Python file without dependencies. How sending is switched on
for the laptops, and what exactly is sent, is described in
[docs/office-mode.md](../../docs/office-mode.md#the-log-of-the-service-on-a-server-of-the-company).

## What you get on the server

```
/var/lib/vpn-logs/
    anna/                        VPN login
        anna-macbook/            computer
            2026-12-25.log       log of the service, text
            2026-12-25.jsonl     records, one in a line
    no-user/                     if there is no login, or office.json says not to name it
        pc-7/
    .ids/2026-12-25              numbers of the uploads taken
```

The `.log` file is for reading and for an ordinary `grep`. Before the lines of every
upload stands a line of the server: when the upload arrived, from which address, its
number and its place in the log of the laptop.

```
=== 2026-12-25T12:00:00+00:00 10.20.200.7 upload 00000000000000000000000000000001 from 4096 skipped 0 ===
```

Every line of the `.jsonl` file is one JSON object. An `upload` record is the upload
itself: version of the program, system, computer, login, gateway, address in the tunnel.
A `session` record is one connection attempt, a `journal` record is one entry of the
journal of the mode "Outside the office". Every record has the time it was received and
the address it came from.

```
{"record":"session","received":"2026-12-25T12:00:00+00:00","address":"10.20.200.7","id":"00000000000000000000000000000001","session":{"gateway":"vpn.example.com","way":"ikev2","lost":0}}
```

```sh
grep -r 'certificate' /var/lib/vpn-logs/anna/
grep -h '^{"record":"session"' /var/lib/vpn-logs/anna/*/2026-12-25.jsonl | jq .session
```

Names of folders are made of lower-case Latin letters, digits and `. _ @ -` only, and
are no longer than 64 characters. Any other character of a login or of a computer name
becomes `_`, and a short tail is added to the name, so that two different names do not
end up in one folder. The real name is in the `upload` record.

## What you need

- A Linux server in the internal network that VPN clients reach through the tunnel. The
  smallest virtual machine will do.
- Python 3.8 or newer. Nothing else has to be installed.
- Port 8514 (TCP) open from the addresses of VPN clients.
- A name for the server in the internal DNS: the laptop asks the DNS servers that the
  VPN has named.
- Room on the disk: without any setting the server takes no more than 10 GB.

## Three steps

### 1. Make a certificate

A certificate for the name of the server from an authority the laptops trust will do.
The program does not see the keychain of macOS: on a Mac a server with a certificate of
the company's own authority needs its key in `office.json`.
It is easier to make one of your own and to put its key into `office.json`: the laptops
then look at the key alone. Once, in this folder (the program `openssl` is needed):

```sh
sh make-key.sh
```

It makes the files `logs.key` and `logs.crt` and prints the line for `office.json`:

```
For office.json:
  "keys": ["5f0c…"]
```

The file `logs.key` is secret and belongs on this server only. Do not take the key of
another service. The script never overwrites files that exist.

### 2. Start the server

**For a trial**, without administrator rights:

```sh
python3 log_server.py --dir ./vpn-logs --cert logs.crt --key logs.key \
    --listen 10.20.0.7:8514 --allow 10.20.200.0/22
```

`--listen` is the address of this server, `--allow` the addresses the VPN gives to its
clients: uploads are taken from these only. The server prints the key of its
certificate, the same the script printed, and then one line for every upload it has
taken. Ctrl+C ends it.

```
Taking logs on https://10.20.0.7:8514 with the key 5f0c…
```

**For permanent use** make it a service of systemd under a user of its own without
rights. The steps are at the top of [vpn-log-server.service](vpn-log-server.service):
make the user, copy the files, change the line marked `CHANGE`, switch the service on.
The server does not start as root.

**Behind nginx.** If the server runs nginx with a certificate already, the log server
can stand behind it: nginx answers the laptops over HTTPS, and `log_server.py` listens
on `127.0.0.1` only. The example is [nginx-logs.conf](nginx-logs.conf). The server needs
the option `--real-ip-header X-Real-IP`, or all laptops are one address to it. Without
`--cert` and `--key` the server listens only on addresses of its own computer.

### 3. Name the server in office.json

```json
"logs": {"url": "https://logs.example.com:8514/", "keys": ["5f0c…"], "everyHours": 2, "user": true}
```

`keys` is the key the script and the server printed; with a certificate from an
authority this field is not needed. `"user": false` means not to name the login: the
logs then lie in `no-user`, by computer. The path in the address may be any. The rest
about the field `logs` is in [docs/office-mode.md](../../docs/office-mode.md#the-log-of-the-service-on-a-server-of-the-company).

## Test it

Whether the server is alive (good for monitoring, too):

```sh
curl -k https://10.20.0.7:8514/health
```

```
{"ok": true}
```

The answer `{"ok": false}` with status 503 means that the folder cannot be written to.

An upload made by hand, from a computer whose address is in `--allow`:

```sh
curl -k -H 'Content-Type: application/json' --data-binary '{"schema":1,"id":"00000000000000000000000000000001","installation":"00000000000000000000000000000002","computer":"test","user":"test","log":{"text":"hello\n"}}' https://10.20.0.7:8514/
```

```
{"stored": true, "known": false}
```

The folder gets `test/test/` with the files of today. The same command once more
answers `{"stored": true, "known": true}` and adds nothing: an upload with the same
number is stored once. Delete the folder `test` afterwards.

To an address that is not in `--allow` the server gives no answer at all: the connection
is closed.

## How much room and for how long

| Option | What it limits |
| --- | --- |
| `--days N` | Files older than so many days are deleted (30 without any setting). Checked at the start and once an hour |
| `--quota-user MB` | Megabytes for one user (200). When they are used up, the oldest files of that user are deleted |
| `--quota-total MB` | Megabytes for the whole folder (10240). When they are used up, the oldest files are deleted, and in a flood those of whoever has added most |
| `--files N` | Files in the whole folder (200000). When there are so many, the same |
| `--daily-installation MB` | Megabytes that one installation of the program adds in a day (32) |
| `--daily-address MB` | Megabytes that are added from one address in a day (64). An IPv6 network of `/64` counts as one address |

**The quotas.** Old files make room for a new upload. If a user has filled the whole
quota within one day, the file of that day begins anew. Without a login
(`"user": false`, or a VPN that lets in by certificate) the quota of a user counts for
every computer.

When the whole folder is full, the oldest files are deleted, whoever they belong to. A
flood is another matter: if more than an eighth of the folder has been added since
yesterday, whoever has added most gives the oldest file of their own; what was given is
taken off, and the next file comes from whoever is ahead then, until what is too much is
gone.

**The megabytes a day** are counted as they go into the files, and every new file costs
50 KB more. What was used comes back evenly: a day later all of it is free. An upload
beyond them gets the answer 503, and its lines stay on the laptop until the next time. An
ordinary laptop needs no more than 7 MB a day, even if it sends the most it can every two
hours: 512 KiB of the log.

The server counts and deletes only its own files: `YYYY-MM-DD.log` and
`YYYY-MM-DD.jsonl` in the folders of computers, and the lists in `.ids`. It leaves
everything else in the folder alone and follows no links.

## What the server does not take

| What | Limit | What the laptop hears |
| --- | --- | --- |
| The body of a request | 256 KiB | 413 |
| The same after unpacking | 1 MiB | 413 |
| The headers of a request | 8 KiB | 431 |
| One connection, from the first byte to the last | 30 seconds | The connection is closed |
| Connections from one address at a time | 4, `--connections-address N`; the server has 64 places in all | Those beyond are closed |
| Uploads of one installation in 10 minutes | 6, `--rate-installation N` | 503 and `Retry-After` |
| Uploads from one address in 10 minutes | 120, `--rate-address N` | 503 and `Retry-After` |
| Connection attempts in one upload | 100 | Those beyond, the oldest, are not written |
| Entries of the office journal in one upload | 2000 | The same; how many are gone is said in the `upload` record, field `dropped` |

What the program does with an answer:

| Answer | When | What the program does |
| --- | --- | --- |
| 200 | The upload is stored, or was stored before | The next upload begins behind this one |
| 400 | This is no JSON, another `schema`, no `id` or `installation` | Does not send this part again |
| 404 | `GET` of anything but `/health` | — |
| 405 | Neither `POST` nor `GET` | — |
| 411 | No `Content-Length` | Does not send this part again |
| 413 | Too much | Sends half as much, the newest |
| 415 | `Content-Type` is not `application/json`, or `Content-Encoding` is not `deflate` | Does not send this part again |
| 431 | The headers are too long | Does not send this part again |
| 500 | It could not be stored: no room left, no rights for the folder | Keeps it and tries once more after 10 minutes |
| 503 | Too often, or too much for one day | Keeps it and tries once more |

Uploads beyond a limit get 503 and not 429: what the server refused with a 4xx the
program does not send again, and these lines are still wanted.

### If all laptops come from one address

Some VPN gateways show all their clients under one address. To the server that is one
sender, and the limits for an address have to be multiplied by the number of laptops:

| Option | What to set |
| --- | --- |
| `--rate-address` | Twice the number of laptops: in the morning all connect at nearly the same time, and an upload whose answer got lost comes once more |
| `--daily-address` | 7 MB for every laptop. Real laptops send far less: look after a week how much the folder grows in a day, and set twice that |
| `--connections-address` | 48: the other places of the server are left for the check of `/health`. Behind nginx this limit does not apply |

For 200 laptops: `--rate-address 400 --daily-address 1400 --connections-address 48`.

With these numbers a folder of 10 GB can be full within a week. For the logs to stay 30
days, `--quota-total` has to be 30 times what the folder grows in a day.

## What the limits protect from, and what they do not

They protect:

- **The disk of the server.** The folder takes no more than `--quota-total`, whatever is
  sent.
- **From a broken laptop.** If the program on it writes its log without end, it gets no
  farther than `--daily-installation`.
- **The logs of the others from one sender.** From one address no more than 2 GB of the 10
  are added in 30 days, under whatever names. That stays so as long as `--daily-address`
  times `--days` is much less than `--quota-total`.
- **From a flood.** Whatever is sent, in a full folder what is new takes the place of what is
  old for no more than an eighth of the folder in two days. The rest of the room is made by
  whoever has added most in these days.

They do not protect:

- **A person from somebody who writes under their login.** The login and the number of the
  installation are what the sender says. `--quota-user` saves the room of the others, not
  the logs of that person: from one address they can be pushed out in four days. Who did
  it can be seen from the address in every record.
- **From many senders at once.** From six addresses the folder can be filled within a
  month. The old files of honest users are then deleted sooner than after 30 days. And from
  sixteen all 64 places can be taken, and the others have to wait.
- **Neighbours under one address from each other.** If all laptops come from one address,
  one sender can use up all that this address is given, megabytes and places. The uploads
  of the others then wait on the laptops, and the oldest lines in them give way to new ones.
- **After a restart.** How much somebody has sent in a day and in 10 minutes is known to
  the server only while it runs.

Logs that must not be lost should be copied to another computer every day.

## All options

| Option | What it is |
| --- | --- |
| `--dir FOLDER` | The folder with the logs. The server makes it if it is not there |
| `--cert FILE` | Certificate for HTTPS. Without it plain HTTP, only for an nginx on the same computer |
| `--key FILE` | The secret key of the certificate |
| `--listen ADDRESS:PORT` | Where to answer; may be repeated. Without any setting `0.0.0.0:8514` with a certificate and `127.0.0.1:8514` without |
| `--allow RANGE` | Take uploads from these addresses only; may be repeated |
| `--deny RANGE` | Never from these; stronger than `--allow` |
| `--real-ip-header NAME` | The header in which an nginx on the same computer names the address of the laptop |

## What is in the logs and who sees them

- The logs have logins, names of computers, addresses and the times of connections.
  There are no passwords, no answers to login questions and no keys in them: the program
  takes them out before it sends.
- The files can be read by the user the server runs as, and by its group. To let a
  person read the logs, add that person to this group.
- The login is what the laptop says, the server does not check it. The address an upload
  came from is what the server sees itself.

## What must never be done

- **Open the server to the internet or to the office networks.** Logs come through the
  VPN only, so `--allow` should have the addresses of VPN clients and no others. Whoever
  can send a request can write anything under any name.
- **Start it as root.** The server needs no rights, and it refuses.
- **Put something of your own into the folder with the logs** under a name like
  `2026-12-25.log`: the server takes such a file for its own and deletes it some day.
- **Let logs travel without HTTPS** farther than one computer. Without a certificate
  the server does not even listen on other addresses.
