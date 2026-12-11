; Net Router installer hooks.
; The application's manifest requires administrator rights, so the installer
; and the uninstaller request them too: CreateProcess from an unelevated
; process fails with 740 on such an executable, which would leave the finish
; page unable to start the app and the uninstall cleanup below unable to run.
RequestExecutionLevel admin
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
