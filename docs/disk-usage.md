# Что программа пишет на диск и сколько

[English version below](#what-the-program-writes-to-disk-and-how-much)

Ни один файл программы не растёт без конца. Ниже все файлы, которые пишут служба, окно,
установщики и скрипты, и предел каждого. В последнем столбце — набор тестов (`ctest -R <имя>`),
в котором файл заполняют дальше предела. «КБ» и «МБ» здесь — 1024 и 1024 × 1024 байта.

Журнал, который вырос, не обрывается на полуслове: остаются последние строки, целиком.

## Файлы в macOS

| Файл | Что это | Предел | Тест |
|---|---|---|---|
| `/var/log/openconnect-network-service-error.log` и `….previous` | журнал службы | два файла, каждый немного больше 1 МБ: после 1 МБ служба начинает новый, прежний один. Прежний старше 30 дней удаляется | `service-log` |
| `/var/log/openconnect-network-service.log` | то, что печатают сетевой скрипт и другие программы, запущенные службой | 1 МБ; когда больше, остаются последние 512 КБ | `disk-limits`, `service-contract` |
| `/var/log/openconnect-killswitch-boot.log`, `/var/log/openconnect-killswitch-boot-error.log` | запуск блокировки при загрузке системы | 256 КБ каждый; при очередном запуске от большего остаются последние 128 КБ | `disk-limits`, `installer-script-safety` |
| `/Library/Application Support/OpenConnect-GUI-KillSwitch/office-journal.jsonl` и `office-journal.1.jsonl` | [журнал блокировки вне офиса](office-mode.md#журнал) | два файла, каждый немного больше 512 КБ | `office-mode` |
| там же: `office-state.json` | что служба помнит о режиме «Вне офиса» | один файл, записывается целиком; помнит не больше 64 сетей, это десятки килобайт | `office-rules` |
| там же: `local-networks.json` | [сети, в которых разрешены устройства](local-network.md) | не больше 32 сетей | `local-networks` |
| там же: `log-upload.json` | до какого места журнал службы [отправлен на сервер компании](office-mode.md#журнал-службы-на-сервере-компании); файла нет, пока в `office.json` нет поля `logs` | 64 КБ: один файл, записывается целиком, в нём не больше 50 строк о подключениях | `log-ship` |
| там же: `office.json`, `office.default.json` | файл администратора и его копия из установщика | 64 КБ каждый | `office-tool` |
| там же: `boot.json`, `service.json`, `default-servers.json`, `office-suspended` | настройки службы | по одному файлу, записываются целиком: килобайты | — |
| там же и в `/var/run/openconnect-gui-killswitch`: `boot.json.corrupt.*`, `state.json.corrupt.*` | повреждённый файл настроек, отложенный для разбора | три последних для каждого файла | `killswitch-safety`, `recovery-script-safety`, `disk-limits` |
| `/var/run/openconnect-gui-killswitch`, `/var/run/vpnc` | состояние блокировки и сетевого скрипта на время работы | по одному файлу на службу; macOS очищает `/var/run` при каждой загрузке | — |
| `~/Library/Logs/OpenConnect-GUI-KillSwitch/*.log` | журнал окна, свой у каждой учётной записи | три файла по 1 МБ: текущий и два прежних. Прежние старше 30 дней удаляются при запуске окна | `disk-limits` |
| `OpenConnect-report-<дата>.zip` на рабочем столе | [отчёт для поддержки](windows.md#отчёт-для-поддержки) | один файл на каждое нажатие «Собрать отчёт…», несколько мегабайт: в нём только концы журналов. Программа их не удаляет | `report`, `report-parts` |
| временная папка учётной записи и `/tmp` | файл для окна «Офисная сеть» на время вопроса администратору; временные файлы службы на время подключения | убираются сразу после использования; что осталось после сбоя, удаляет сама macOS | — |

Журнал установки пакета ведёт macOS в `/var/log/install.log` и сама следит за его размером.

## Файлы в Windows

| Файл | Что это | Предел | Тест |
|---|---|---|---|
| `C:\ProgramData\OpenConnect-GUI-KillSwitch\service.log` и `service.log.previous` | журнал службы | два файла, каждый немного больше 1 МБ. Прежний старше 30 дней удаляется | `service-log` (правило; сама замена файла в Windows проверяется на Windows) |
| там же: `tmp\vpnc.log` | журнал сетевого скрипта: он дописывает его при каждом подключении | 256 КБ; служба смотрит при запуске и раз в час, от большего остаются последние 128 КБ | `disk-limits` |
| там же: остальное в `tmp` | временные файлы службы на время подключения | убираются сразу; что осталось после сбоя и старше суток, удаляется при запуске службы | `disk-limits` |
| там же: `office-journal.jsonl`, `office-journal.1.jsonl`, `office-state.json`, `local-networks.json`, `log-upload.json`, `state.json`, `service.json` | как в macOS | как в macOS | как в macOS |
| `C:\Program Files\OpenConnect-GUI-KillSwitch\installer.log` | вывод системных команд установщика | 512 КБ и вывод одной команды, затем начинается заново | `installer-script-safety` |
| там же: `office.json`, `office.default.json`, список серверов | файлы администратора | 64 КБ каждый | `office-tool` |
| `%LOCALAPPDATA%\OpenConnect-GUI Team\OpenConnect VPN + Kill Switch\logs\*.log` | журнал окна, свой у каждой учётной записи | три файла по 1 МБ, прежние старше 30 дней удаляются при запуске окна | `disk-limits` |
| `%TEMP%\openconnect-office-<номер>\office.json` | файл для окна «Офисная сеть» на время вопроса администратору | убирается, когда окно закрыто; папку, оставшуюся после сбоя, окно удаляет при следующем запуске, когда её файлу больше суток | `disk-limits` |
| `OpenConnect-report-<дата>.zip` на рабочем столе | отчёт для поддержки | как в macOS | `report`, `report-parts` |

Настройки окна (реестр в Windows, файл настроек в macOS) и сохранённые пароли растут только
вместе со списком серверов. Удаление программы убирает файлы службы, а с галочкой «Удалить
также мои серверы, настройки и сохранённые пароли» (в macOS — скрипт очистки из образа) и то,
что накопила учётная запись, из которой удаляют. Журналы окна в других учётных записях и
отчёты на рабочем столе остаются.

## Если что-то мешает

- Журнал службы открыт другой программой, и Windows не даёт его переименовать, или имя
  `….previous` занято папкой: журнал растёт дальше, пока не станет в восемь раз больше предела
  (8 МБ), и тогда начинается заново в том же файле. Так же поступает журнал блокировки вне
  офиса (4 МБ).
- Журнал службы удалили, пока служба работает (macOS): служба заводит новый файл с тем же
  именем, а удалённый перестаёт занимать место. Удалённые журналы запуска при загрузке и
  сетевого скрипта обнуляются, как только перейдут свой предел, а после перезапуска получают
  имя снова.
- Журнал службы уходит на сервер компании (поле `logs`), а его файл начат заново или удалён:
  на сервер идёт то, что записано после этого. Прежний файл, который уже отправлен, второй
  раз не уходит; строки, которые не успели уйти, потеряны.
- Диск полон: служба и блокировка работают дальше, строки журнала теряются.

---

# What the program writes to disk and how much

[Русская версия выше](#что-программа-пишет-на-диск-и-сколько)

No file of the program grows without end. Below are all files that the service, the window,
the installers and the scripts write, each with its limit. The last column names the test
suite (`ctest -R <name>`) that fills the file past its limit. "KB" and "MB" are 1024 and
1024 × 1024 bytes here.

A log that has grown is not cut in the middle of a line: its last lines stay, whole.

## Files on macOS

| File | What it is | Limit | Test |
|---|---|---|---|
| `/var/log/openconnect-network-service-error.log` and `….previous` | the log of the service | two files, each a little over 1 MB: after 1 MB the service begins a new one and keeps one before it. The one before goes when it is older than 30 days | `service-log` |
| `/var/log/openconnect-network-service.log` | what the network script and other programs started by the service print | 1 MB; when it is longer, its last 512 KB stay | `disk-limits`, `service-contract` |
| `/var/log/openconnect-killswitch-boot.log`, `/var/log/openconnect-killswitch-boot-error.log` | the start of the block when the system starts | 256 KB each; at the next start the last 128 KB of a longer one stay | `disk-limits`, `installer-script-safety` |
| `/Library/Application Support/OpenConnect-GUI-KillSwitch/office-journal.jsonl` and `office-journal.1.jsonl` | [the journal of blocking outside the office](office-mode.md#the-journal) | two files, each a little over 512 KB | `office-mode` |
| same folder: `office-state.json` | what the service remembers about "Outside the office" | one file, written whole; it remembers at most 64 networks, which is tens of kilobytes | `office-rules` |
| same folder: `local-networks.json` | [the networks whose devices are allowed](local-network.md#printers-and-other-devices-at-home) | at most 32 networks | `local-networks` |
| same folder: `log-upload.json` | up to which place the log of the service [has gone to the server of the company](office-mode.md#the-log-of-the-service-on-a-server-of-the-company); there is no such file while `office.json` has no field `logs` | 64 KB: one file, written whole, with at most 50 lines about connections | `log-ship` |
| same folder: `office.json`, `office.default.json` | the file of the administrator and the copy the installer brought | 64 KB each | `office-tool` |
| same folder: `boot.json`, `service.json`, `default-servers.json`, `office-suspended` | settings of the service | one file each, written whole: kilobytes | — |
| same folder and `/var/run/openconnect-gui-killswitch`: `boot.json.corrupt.*`, `state.json.corrupt.*` | a damaged settings file, set aside to be looked at | the last three of each file | `killswitch-safety`, `recovery-script-safety`, `disk-limits` |
| `/var/run/openconnect-gui-killswitch`, `/var/run/vpnc` | the state of the block and of the network script while they run | one file of each kind per service; macOS empties `/var/run` at every start | — |
| `~/Library/Logs/OpenConnect-GUI-KillSwitch/*.log` | the log of the window, one per account | three files of 1 MB: the present one and two before it. Those older than 30 days go when the window starts | `disk-limits` |
| `OpenConnect-report-<date>.zip` on the desktop | [the report for support](windows.md#report-for-support) | one file for each press of "Make a report…", a few megabytes: it holds only the ends of the logs. The program does not delete them | `report`, `report-parts` |
| the temporary folder of the account and `/tmp` | the file of the "Office network" window while the administrator is asked; temporary files of the service for the time of a connection | removed right after use; what a failure leaves is deleted by macOS itself | — |

The log of the package installation is kept by macOS in `/var/log/install.log`, which looks
after its size itself.

## Files on Windows

| File | What it is | Limit | Test |
|---|---|---|---|
| `C:\ProgramData\OpenConnect-GUI-KillSwitch\service.log` and `service.log.previous` | the log of the service | two files, each a little over 1 MB. The one before goes when it is older than 30 days | `service-log` (the rule; the exchange of the file itself is tried on Windows) |
| same folder: `tmp\vpnc.log` | the log of the network script, which adds to it at every connection | 256 KB; the service looks at its start and once an hour, and of a longer one the last 128 KB stay | `disk-limits` |
| same folder: everything else in `tmp` | temporary files of the service for the time of a connection | removed at once; what a failure left and is older than a day goes when the service starts | `disk-limits` |
| same folder: `office-journal.jsonl`, `office-journal.1.jsonl`, `office-state.json`, `local-networks.json`, `log-upload.json`, `state.json`, `service.json` | as on macOS | as on macOS | as on macOS |
| `C:\Program Files\OpenConnect-GUI-KillSwitch\installer.log` | what the system commands of the installer print | 512 KB and the output of one command, then it begins anew | `installer-script-safety` |
| same folder: `office.json`, `office.default.json`, the list of servers | files of the administrator | 64 KB each | `office-tool` |
| `%LOCALAPPDATA%\OpenConnect-GUI Team\OpenConnect VPN + Kill Switch\logs\*.log` | the log of the window, one per account | three files of 1 MB; those older than 30 days go when the window starts | `disk-limits` |
| `%TEMP%\openconnect-office-<number>\office.json` | the file of the "Office network" window while the administrator is asked | removed when the window closes; a folder that a failure left is deleted at the next start of the window once its file is a day old | `disk-limits` |
| `OpenConnect-report-<date>.zip` on the desktop | the report for support | as on macOS | `report`, `report-parts` |

The settings of the window (the registry on Windows, a preferences file on macOS) and saved
passwords grow only with the list of servers. Removing the program takes the files of the
service along, and with "Delete my servers, settings and remembered passwords as well" (on
macOS: the cleanup script of the disk image) also what the account it is removed from has
collected. The logs of the window in other accounts and the reports on the desktop stay.

## When something is in the way

- Another program holds the log of the service open and Windows does not let it be renamed,
  or the name `….previous` is taken by a folder: the log goes on growing until it is eight
  times its limit (8 MB), and then begins anew in the same file. The journal of blocking
  outside the office does the same (4 MB).
- The log of the service was deleted while the service runs (macOS): the service makes a new
  file of that name, and the deleted one stops taking room. A deleted log of the start at
  system start or of the network script is emptied whenever it passes its limit, and has a
  name again after the next restart.
- The log of the service goes to the server of the company (the field `logs`), and its file
  was begun anew or deleted: what is written after that goes to the server. The file before
  it, which has gone already, does not go a second time; lines that had not gone yet are lost.
- The disk is full: the service and the block go on, lines of the log are lost.
