# Сервер проверки офиса

[English version below](#office-check-server)

OpenConnect Kill Switch умеет закрывать интернет без VPN везде, кроме офиса: строка
**«Блокировать интернет без VPN»**, значение **«Вне офиса»**. Чтобы отличить офис
от любой другой сети, программа спрашивает о внутренней записи офисный DNS или
маленький сервер внутри офисной сети. Начинать проще с DNS, ставить для него ничего не
нужно. Такой сервер нужен там, где офис нельзя дать подделать. В этой папке всё для
него. Как настроить сам режим на ноутбуках, рассказано в
[docs/office-mode.md](../../docs/office-mode.md#по-чему-узнаётся-офис).

## Как ноутбук узнаёт офис

Ноутбук подключается к серверу по TLS и смотрит на две вещи.

1. **Ключ сервера.** У сервера есть секретный ключ, которого больше нигде нет,
   а ноутбук знает его отпечаток. Такой же внутренний адрес бывает и в чужой сети,
   но ответить за этот сервер без его секретного ключа нельзя.
2. **Адрес ноутбука.** Сервер отвечает одной строкой: с какого адреса к нему
   пришли. Если это собственный адрес ноутбука, между ними нет ни VPN, ни подмены
   адресов.

Сервер не спрашивает имя и пароль, не пропускает через себя чужой трафик и ничего
не хранит.

## Что понадобится

- Два или три сервера в офисной сети. Хватит самой маленькой виртуальной машины
  или сервера, где уже работает nginx. Ставьте их на разное оборудование: пока
  отвечает хотя бы один, офис узнаётся.
- У каждого — постоянный внутренний адрес. Имена не подходят: пока интернет
  закрыт, DNS на ноутбуке не работает.
- Порт 8443 (TCP), открытый к этим серверам из всех офисных сетей.
- Программа `openssl` на компьютере, где вы делаете ключи. В macOS и почти в любом
  Linux она уже есть.

## Три шага

### 1. Сделать ключи

Один раз, в этой папке:

```sh
sh make-keys.sh
```

Появится папка `office-keys`, а на экране — отпечатки двух ключей:

```
For office.json:
  "keys": ["sha256/…", "sha256/…"]
```

| Файлы | Что это |
| --- | --- |
| `office-a.key`, `office-b.key` | Секретные ключи. Их место — на серверах проверки и нигде больше. |
| `office-a.crt`, `office-b.crt` | Сертификаты к этим ключам. Не секретны. |

Ключ `a` — для первого сервера, запасной ключ `b` — для второго (третьему дайте
любой из них). Так запасной ключ работает с первого дня, и если с ключом `a`
что-то случится, ноутбуки уже знают `b`.

Копию папки `office-keys` храните там же, где остальные секреты компании. Готовые
файлы скрипт никогда не перезаписывает.

### 2. Запустить серверы

**Для пробы** хватит Python 3.8 или новее, без прав администратора:

```sh
python3 check_server.py --cert office-keys/office-a.crt --key office-keys/office-a.key \
    --deny 10.20.200.0/22 --deny 10.20.60.0/24 --allow 10.20.0.0/16
```

`--allow` — кому отвечать: вся внутренняя сеть. `--deny` — кому не отвечать никогда:
адреса VPN-клиентов и гостевой Wi-Fi. Обе настройки можно повторять, `--deny`
сильнее. Сервер напечатает отпечаток своего ключа, а потом по строке на каждую
проверку: время и адрес. Остановить — Ctrl+C.

**Для постоянной работы** возьмите nginx:

1. Поставьте nginx с модулем stream. Debian и Ubuntu:
   `sudo apt install nginx libnginx-mod-stream`. RHEL и родственные системы:
   `sudo dnf install nginx nginx-mod-stream`.
2. Положите на сервер его ключ:

   ```sh
   sudo mkdir -m 700 /etc/nginx/office-check
   sudo cp office-a.crt office-a.key /etc/nginx/office-check/
   sudo chmod 600 /etc/nginx/office-check/office-a.key
   ```

3. Скопируйте `nginx-stream.conf` в `/etc/nginx/office-check.conf` и поправьте
   строки с пометкой `CHANGE`: имя ключа (на втором сервере — `office-b`), адреса
   VPN-клиентов, гостевые сети и всю внутреннюю сеть.
4. Допишите в самый конец `/etc/nginx/nginx.conf`, после раздела `http { … }`:
   `include /etc/nginx/office-check.conf;`
5. Проверьте и включите: `sudo nginx -t && sudo systemctl reload nginx`.

### 3. Вписать серверы в office.json

```json
"servers": ["10.20.0.5:8443", "10.30.0.5:8443"],
"keys": ["sha256/…", "sha256/…"],
```

В образце [docs/office.example.json](../../docs/office.example.json) эти строки встают на
место `dns` и `records`. Если оставить и то и другое, офисом будет считаться и сеть, где
верна одна только запись в DNS. Все поля объяснены в
[docs/office-mode.md](../../docs/office-mode.md#все-поля-officejson).

## Проверить

Лучше всего самой программой, с ноутбука. Команда ничего не меняет, прав
администратора не нужно.

macOS:

```sh
'/Applications/OpenConnect-GUI-KillSwitch.app/Contents/MacOS/OpenConnect-GUI-KillSwitch' --office-check office.json
```

Windows (PowerShell):

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --office-check office.json | Out-Host
```

Для каждого сервера будет строка с ответом:

| Ответ | Что это значит | Что делать |
| --- | --- | --- |
| `the office` | Ключ верный, адреса совпали | Всё хорошо |
| `another key` | По этому адресу отвечает кто-то другой или на сервере не тот ключ; рядом напечатан его отпечаток | В чужой сети так и должно быть. В офисе сравните отпечаток с `keys` |
| `another way` | Ключ верный, но сервер видит не тот адрес, который у ноутбука | На пути меняют адреса: VPN, NAT, балансировщик. Уберите его с пути (см. ниже) |
| `no answer` | Сервер не ответил или повесил трубку | В чужой сети так и должно быть. В офисе: сервер запущен? порт открыт? адрес ноутбука не попал в `deny`? Для последнего включите на время пробы две строки журнала в `nginx-stream.conf`: статус `403` — отказ |

Проверьте все места: каждый этаж и филиал, кабель и рабочий Wi-Fi — `the office`;
гостевой Wi-Fi, раздача с телефона, дом — любой другой ответ.

То же без этой программы, с macOS или Linux. Отпечаток ключа, который показывает
сервер:

```sh
openssl s_client -connect 10.20.0.5:8443 </dev/null 2>/dev/null | openssl x509 -noout -pubkey \
    | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64
```

Если сервер не ответил, команда напечатает ошибки и `47DEQpj8HBSa…` — отпечаток
пустоты.

Адрес, который видит сервер, — последняя строка в ответ на команду (наберите её в
терминале):

```sh
openssl s_client -quiet -connect 10.20.0.5:8443
```

Подключите VPN из дома и повторите обе команды: сервер должен сразу разорвать
соединение. Первая команда годится и для мониторинга: обычная проверка порта не
заметит, что на сервере оказался не тот ключ.

## Чего делать нельзя

- **Открывать сервер в интернет** — ни пробросом порта, ни через облако или
  обратный прокси. Офисом сможет показаться любая сеть.
- **Брать ключ другого сервиса** (сайта, шлюза VPN) или использовать этот ключ
  где-то ещё. Офисом покажется любая сеть, из которой виден тот сервис.
- **Отвечать адресам VPN-клиентов.** Домашний роутер, который сам держит VPN до
  офиса, превратит квартиру в «офис». Гостевые сети запретите по той же причине:
  там нужен VPN, как в кафе.
- **Ставить между офисом и сервером подмену адресов** (NAT, балансировщик): сервер
  увидит чужой адрес, и ни один ноутбук не узнает офис. Если иначе никак, поставьте
  в `office.json` `"checkAddress": false`; тогда ноутбуки верят одному ключу, и
  запреты в `deny` становятся единственной защитой.
- **Класть файлы `.key`** на ноутбуки, в почту, в чат или в git. В `office.json`
  идут только отпечатки.

## Как сменить ключ и никого не закрыть

Правило одно: **в любой момент хотя бы один сервер работает на ключе, который уже
знает каждый ноутбук.** Ноутбук из отпуска может вернуться через месяц.

Срок сертификата ни на что не влияет: ноутбуки смотрят только на ключ. Менять его
нужно, если файл `.key` мог попасть к посторонним.

Спокойная смена `a` на `c`:

1. `sh make-keys.sh office-keys c` — появится третий ключ.
2. Добавьте его отпечаток в `keys` (теперь там `a`, `b` и `c`), увеличьте `version`
   и раздайте `office.json`.
3. Когда файл получили все, поставьте ключ `c` на сервер, где был `a`.
4. Уберите отпечаток `a` из `keys`, увеличьте `version` и раздайте файл ещё раз.

Ключ `a` попал к посторонним:

1. Сразу переведите серверы с ключа `a` на `b`: ноутбуки его уже знают.
2. Сразу раздайте `office.json` без `a`: в `keys` остаются `b` и новый `c`. Ноутбук
   перестаёт верить ключу `a`, когда по новому файлу первый раз узнает офис; до тех пор
   действует и прежний файл.
3. Когда файл получили все, переведите один из серверов на `c`.

---

# Office check server

OpenConnect Kill Switch can close the internet without a VPN everywhere except in the
office: the row **"Block the internet without VPN"**, value **"Outside the
office"**. To tell the office from any other network the program asks the DNS of the
office for an internal record, or a small server inside the office network. Beginning
with DNS is easier, there is nothing to install for it. Such a server is for places
where nobody must be able to fake the office. This folder has everything it needs. How
the mode itself is set up on the laptops is described in
[docs/office-mode.md](../../docs/office-mode.md#how-the-office-is-recognised).

## How a laptop recognises the office

The laptop connects to the server over TLS and looks at two things.

1. **The key of the server.** The server has a secret key that exists nowhere else,
   and the laptop knows its fingerprint. The same internal address can be in use in
   another network, but nobody can answer for this server without its secret key.
2. **The address of the laptop.** The server answers with one line: the address the
   visitor came from. If this is the laptop's own address, there is neither a VPN nor
   address translation between them.

The server asks for no name or password, passes nobody's traffic on and stores
nothing.

## What you need

- Two or three servers in the office network. The smallest virtual machine will do, or
  a server that runs nginx already. Put them on different hardware: the office is
  recognised as long as one of them answers.
- A fixed internal address for each. Names do not work: while the internet is closed,
  there is no DNS on the laptop.
- Port 8443 (TCP) open to these servers from all office networks.
- The program `openssl` on the computer where you make the keys. macOS and nearly
  every Linux have it.

## Three steps

### 1. Make the keys

Once, in this folder:

```sh
sh make-keys.sh
```

It makes the folder `office-keys` and prints the fingerprints of two keys:

```
For office.json:
  "keys": ["sha256/…", "sha256/…"]
```

| Files | What they are |
| --- | --- |
| `office-a.key`, `office-b.key` | Secret keys. They belong on the check servers and nowhere else. |
| `office-a.crt`, `office-b.crt` | The certificates of these keys. Not secret. |

Key `a` is for the first server, the reserve key `b` for the second (give a third one
either of them). That way the reserve key is in use from the first day, and if
something happens to `a`, the laptops know `b` already.

Keep a copy of the folder `office-keys` where the other secrets of the company are.
The script never overwrites files that exist.

### 2. Start the servers

**For a trial** Python 3.8 or newer is enough, without administrator rights:

```sh
python3 check_server.py --cert office-keys/office-a.crt --key office-keys/office-a.key \
    --deny 10.20.200.0/22 --deny 10.20.60.0/24 --allow 10.20.0.0/16
```

`--allow` says who gets an answer: the whole internal network. `--deny` says who never
does: the addresses of VPN clients and the guest Wi-Fi. Both may be repeated, `--deny`
is stronger. The server prints the fingerprint of its key and then one line for every
check: the time and the address. Ctrl+C ends it.

**For permanent use** take nginx:

1. Install nginx with its stream module. Debian and Ubuntu:
   `sudo apt install nginx libnginx-mod-stream`. RHEL and its relatives:
   `sudo dnf install nginx nginx-mod-stream`.
2. Put the key of this server in place:

   ```sh
   sudo mkdir -m 700 /etc/nginx/office-check
   sudo cp office-a.crt office-a.key /etc/nginx/office-check/
   sudo chmod 600 /etc/nginx/office-check/office-a.key
   ```

3. Copy `nginx-stream.conf` to `/etc/nginx/office-check.conf` and change the lines
   marked `CHANGE`: the name of the key (`office-b` on the second server), the
   addresses of VPN clients, the guest networks and the whole internal network.
4. Add at the very end of `/etc/nginx/nginx.conf`, after the section `http { … }`:
   `include /etc/nginx/office-check.conf;`
5. Test and switch it on: `sudo nginx -t && sudo systemctl reload nginx`.

### 3. Name the servers in office.json

```json
"servers": ["10.20.0.5:8443", "10.30.0.5:8443"],
"keys": ["sha256/…", "sha256/…"],
```

In the example [docs/office.example.json](../../docs/office.example.json) these lines
take the place of `dns` and `records`. With both of them there, a network where only the
DNS record is right counts as the office, too. All fields are explained in
[docs/office-mode.md](../../docs/office-mode.md#all-fields-of-officejson).

## Test it

Best with the program itself, on a laptop. The command changes nothing and needs no
administrator rights.

macOS:

```sh
'/Applications/OpenConnect-GUI-KillSwitch.app/Contents/MacOS/OpenConnect-GUI-KillSwitch' --office-check office.json
```

Windows (PowerShell):

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --office-check office.json | Out-Host
```

It prints one line with the answer of every server:

| Answer | What it means | What to do |
| --- | --- | --- |
| `the office` | The key is right and the addresses match | All is well |
| `another key` | Somebody else answers at this address, or the server has the wrong key; its fingerprint is printed next to it | Right in another network. In the office compare the fingerprint with `keys` |
| `another way` | The key is right, but the server sees another address than the laptop has | Something on the way changes addresses: a VPN, NAT, a load balancer. Take it out of the way (see below) |
| `no answer` | The server did not answer or hung up | Right in another network. In the office: is the server running, the port open, the laptop's address not in `deny`? For the last one switch on the two log lines in `nginx-stream.conf` while you test: status `403` is a refusal |

Test every place: every floor and branch, cable and the Wi-Fi for work must say
`the office`; the guest Wi-Fi, a phone hotspot and your home anything else.

The same without this program, on macOS or Linux. The fingerprint of the key the server
shows:

```sh
openssl s_client -connect 10.20.0.5:8443 </dev/null 2>/dev/null | openssl x509 -noout -pubkey \
    | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64
```

If the server did not answer, the command prints errors and `47DEQpj8HBSa…`, the
fingerprint of nothing.

The address the server sees is the last line this command prints (type it in a
terminal):

```sh
openssl s_client -quiet -connect 10.20.0.5:8443
```

Connect the VPN from home and repeat both commands: the server must hang up at once.
The first command is also good for monitoring: an ordinary check of the port does not
notice a wrong key on the server.

## What must never be done

- **Open the server to the internet**, be it a forwarded port, a cloud or a reverse
  proxy. Any network could then pass for the office.
- **Take the key of another service** (a web site, the VPN gateway) or use this key
  anywhere else. Any network that leads to that service would pass for the office.
- **Answer the addresses of VPN clients.** A home router that keeps a VPN to the office
  would turn a flat into "the office". Refuse guest networks for the same reason: a
  VPN is needed there, as in a café.
- **Put address translation between the offices and the server** (NAT, a load
  balancer): the server sees another address and no laptop recognises the office. If
  there is no other way, set `"checkAddress": false` in `office.json`; the laptops
  then trust the key alone, and `deny` is the only protection left.
- **Put `.key` files** on laptops, into mail, chat or git. `office.json` holds only
  fingerprints.

## How to change a key without closing anybody out

There is one rule: **at every moment at least one server uses a key that every laptop
knows already.** A laptop may come back from a holiday after a month.

The dates of the certificate change nothing: the laptops look at the key alone. Change
it if a `.key` file may have come into other hands.

A planned change from `a` to `c`:

1. `sh make-keys.sh office-keys c` makes a third key.
2. Add its fingerprint to `keys` (now `a`, `b` and `c`), raise `version` and distribute
   `office.json`.
3. When everybody has the file, put key `c` on the server that had `a`.
4. Remove the fingerprint of `a` from `keys`, raise `version` and distribute the file
   once more.

Key `a` came into other hands:

1. Switch the servers from `a` to `b` at once: the laptops know it already.
2. Distribute an `office.json` without `a` at once: `keys` holds `b` and a new `c`. A
   laptop stops trusting `a` when it recognises the office by the new file for the first
   time; until then the file before counts as well.
3. When everybody has the file, switch one of the servers to `c`.
