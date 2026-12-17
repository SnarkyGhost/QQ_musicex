# QQ_musicex

作者：SnarkyGhost

QQ音乐  解码器 你懂的！！！  QQ Music decoder, extract mflac to flac ！！！

## 运行时环境

- Windows 10 / 11
- Python 3.8 及以上（建议 64 位）
- QQ 音乐 Windows 客户端：已安装、正在运行并已登录
- Frida Python 包（客户端取密钥回退时使用）：`frida`（已在 17.x 验证）

## 安装方法

1. 安装 Python：从 python.org 下载安装，安装时勾选“Add python.exe to PATH”。
2. 安装 Frida：

   ```bat
   py -m pip install frida
   ```

3. 获取脚本：克隆或下载本仓库，把 `decrypt_musicex.py` 和 `decrypt_musicex.cmd` 放在同一个文件夹即可，无需编译或安装其他依赖。

## 使用方法

### 拖拽 / 双击

- 把单个或多个 `.mflac` / `.mgg` / `.mmp4` 文件或文件夹拖到 `decrypt_musicex.cmd` 上，只处理拖入的内容。
- 直接双击 `decrypt_musicex.cmd`，处理脚本所在文件夹里的所有可解码文件。

### 命令行

```bat
py decrypt_musicex.py                                # 处理脚本所在文件夹
py decrypt_musicex.py <文件>                          # 只处理单个文件
py decrypt_musicex.py <目录>                          # 处理目录内所有可解码文件（含子目录）
py decrypt_musicex.py <文件或目录...> [-o <输出目录>]     # 可同时传多个
py decrypt_musicex.py -i <文件或目录> -o <输出目录>
py decrypt_musicex.py -i "*"                         # 处理脚本所在文件夹下所有可处理文件
py decrypt_musicex.py -i "目录\*"                     # 等同于 -i "目录"
py decrypt_musicex.py -i <单个文件> -o <输出文件名.flac>
py decrypt_musicex.py -i <目录> -o <输出目录> --no-cache
```

- `-i` 与位置参数规则相同，可传文件、目录或通配符，并且可以重复使用多次。
- 只处理单个文件时，`-o` 可以直接给输出文件名（扩展名须为 `.flac` / `.ogg` / `.m4a` / `.mp3`）；否则视为输出目录。
- `--no-cache`：本次不读取也不写入 `ekey_cache.json`，强制重新获取密钥。
- 在 cmd 中手动输入路径时，含空格或 `&` 等特殊字符请用英文双引号包住整个路径；拖拽文件/文件夹不受影响。
- 输出文件与源文件同名，扩展名按解密结果改为 `.flac` / `.ogg` / `.m4a` / `.mp3`；目标已存在时自动跳过。
- 密钥全自动获取，无需手动处理：优先使用脚本同目录的 `ekey_cache.json` 缓存（20 小时有效），其次通过官方接口，最后通过运行中的 QQ 音乐客户端获取（客户端方式可能会在 QQ 音乐里打开一次该文件）。
- 运行前请保持 QQ 音乐已登录并运行；首次运行会在脚本所在目录生成 `ekey_cache.json`。
- 仅用于个人已购买音乐内容的本地格式转换。
