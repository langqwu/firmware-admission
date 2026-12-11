# 视频截屏素材使用说明

1. 打开 Windows Terminal 或 PowerShell。
2. 进入仓库：

```powershell
Set-Location 'E:\dsh_talking\firmware-admission'
```

3. 启动截屏场景菜单：

```powershell
powershell -ExecutionPolicy Bypass -File '.\materials\视频素材\打开截屏场景.ps1'
```

4. 输入场景编号，例如 `04`。
5. 终端使用深色主题、字号 20 pt 以上，按 `F11` 全屏。
6. 按 `Win+Shift+S`，选择“窗口”或拖动框选终端内容。
7. 截图保存到本目录，文件名与场景编号对应，例如 `04_probe_summary.png`。

也可以直接打开单个场景：

```powershell
powershell -ExecutionPolicy Bypass -File '.\materials\视频素材\打开截屏场景.ps1' -Scene 04
```

截图时不要包含用户名、绝对路径、邮箱、手机号、API Key、Token 或无关通知。
