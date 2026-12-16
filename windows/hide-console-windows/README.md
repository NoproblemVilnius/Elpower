# Убрать мелькающие окна консоли на мини-ПК (itshnik)

`Hide-ConsoleWindows.ps1` ищет фоновые запуски с консольными окнами (Планировщик кроме `\Microsoft\*`,
Run в HKCU/HKLM, папки автозагрузки, службы) и переводит их на скрытый запуск. Ничего не останавливает и не отключает.

Запускать в **PowerShell от имени администратора, под пользователем itshnik**, из папки со скриптом:

1. Аудит (ничего не меняет, показывает: что, как часто, что запускает, план):
   `powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1`
2. Применить (бэкап каждой задачи в `C:\Users\itshnik\task-backup` перед изменением):
   `powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Apply`
   Только часть: `-Only '\EMS\*','*Reda*'`; исключить: `-Exclude '*runner*'`.
3. Проверить LastTaskResult после обычного запуска задач:
   `powershell -ExecutionPolicy Bypass -File .\Hide-ConsoleWindows.ps1 -Mode Verify`
   (с `-RunNow` задачи, которые сейчас не выполняются, будут запущены сразу)
4. Откат всего: `-Mode Rollback`. Одной задачи вручную:
   `Register-ScheduledTask -Xml (Get-Content <бэкап>.xml -Raw) -TaskName <имя> -TaskPath <путь> -Force`
5. Если окна мелькают и после этого: `-Mode Watch -Minutes 15` покажет, кто запускает консольные процессы.

Как скрывается запуск: `python.exe` → `pythonw.exe`, если скрипт не пишет в консоль и не запускает подпроцессы;
иначе, а также для PowerShell (+`-WindowStyle Hidden -NonInteractive`), `.bat/.cmd`, `node` —
`wscript.exe run-hidden.vbs <task>.cmd` (окно 0, ждёт завершения, возвращает код выхода).
Сгенерированные файлы лежат в `C:\Users\itshnik\hidden-launchers` — не удалять.
