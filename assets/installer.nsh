; Net Router installer hooks.
; The application's manifest requires administrator rights, so the installer
; and the uninstaller request them too: CreateProcess from an unelevated
; process fails with 740 on such an executable, which would leave the finish
; page unable to start the app and the uninstall cleanup below unable to run.
RequestExecutionLevel admin

; 安装前自动静默关闭正在运行的 Net Router，避免弹出 "Net Router is running" 提示
; 或因托盘拦截 WM_CLOSE 导致无法直接覆盖安装。
Section -CloseRunningApp
  DetailPrint "正在关闭运行中的 Net Router 以便覆盖安装…"
  StrCpy $3 "$WINDIR\Sysnative\taskkill.exe"
  IfFileExists $3 +2
  StrCpy $3 "$SYSDIR\taskkill.exe"
  nsExec::ExecToStack '"$3" /F /T /IM "Net Router.exe"'
  Pop $0
  Pop $1
  ; 等待系统释放旧程序文件句柄（最多约 5 秒），确保覆盖写入不因文件占用失败。
  StrCpy $2 0
netRouterWaitUnlock:
  IfFileExists "$INSTDIR\Net Router.exe" 0 netRouterUnlockDone
  ClearErrors
  Delete "$INSTDIR\Net Router.exe"
  IfErrors 0 netRouterUnlockDone
  IntOp $2 $2 + 1
  IntCmp $2 25 netRouterUnlockDone 0 netRouterUnlockDone
  IntCmp $2 5 netRouterRetryKill 0 0
  IntCmp $2 15 netRouterRetryKill 0 0
  Goto netRouterWaitSleep
netRouterRetryKill:
  nsExec::ExecToStack '"$3" /F /T /IM "Net Router.exe"'
  Pop $0
  Pop $1
netRouterWaitSleep:
  Sleep 200
  Goto netRouterWaitUnlock
netRouterUnlockDone:
SectionEnd

; 卸载前同样先关闭运行中的 Net Router（保留可执行文件供下方 --cleanup 恢复网络状态）。
Section "un.-CloseRunningApp"
  StrCpy $3 "$WINDIR\Sysnative\taskkill.exe"
  IfFileExists $3 +2
  StrCpy $3 "$SYSDIR\taskkill.exe"
  nsExec::ExecToStack '"$3" /F /T /IM "Net Router.exe"'
  Pop $0
  Pop $1
  Sleep 400
SectionEnd

; 清理旧版带“双线路智能分流”后缀的开始菜单与桌面快捷方式，避免升级后出现重复入口。
!macro customInstall
  Delete "$SMPROGRAMS\Net Router 双线路智能分流.lnk"
  Delete "$DESKTOP\Net Router 双线路智能分流.lnk"
!macroend
; Undo routes, forwarding and IPv6 guard state before the files are removed.
; 清理失败时不能静默删除程序：程序删除后就没有能恢复这些网络设置的执行文件了。
!macro customUnInstall
  ExecWait '"$INSTDIR\Net Router.exe" --cleanup --data-dir "$APPDATA\Net Router"' $0
  StrCmp $0 "0" netRouterCleanupDone
  MessageBox MB_YESNO|MB_ICONEXCLAMATION "网络状态清理未完成（退出码 $0）。IPv6 默认路由、IPv4 转发、专用路由或网卡跃点可能仍被修改，继续卸载会删除可恢复这些设置的 Net Router。$\r$\n$\r$\n仍要继续卸载吗？" /SD IDNO IDYES netRouterCleanupDone
  Abort
netRouterCleanupDone:
!macroend
