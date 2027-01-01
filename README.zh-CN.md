# mc-dumper

面向Windows x64的`Minecraft.Windows.exe`（Bedrock）内存转储工具。读取RTTI和vtable，查找RIP-relative全局引用，并扫描x64代码中的成员访问、函数和指针链候选。

英文文档：[README.md](README.md)

## 模式

默认使用实时捕获。工具连接正在运行的游戏进程，把转储结果写入`output\`。

镜像回放读取之前捕获的模块镜像，不需要启动游戏。

MiniDump模式还会写出`fullDump.dmp`。

## 构建

使用Visual Studio 2022、MSVC和CMake。

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

可执行文件位于`build\Release\mc-dumper.exe`。

## 用法

```powershell
mc-dumper.exe
mc-dumper.exe --no-image
mc-dumper.exe --image output\Minecraft.Windows.exe.image.bin --base <runtime base>
mc-dumper.exe --exe Minecraft.Windows.exe --pid 1234 --full-dump
```

实时捕获需要管理员权限。游戏运行在AppContainer进程中，普通用户进程无法读取它的全部内存。

参数：

```text
--out <dir>       输出目录。默认是<exe目录>\output
--exe <name>      目标进程或模块名。默认是Minecraft.Windows.exe
--pid <pid>       目标进程ID
--full-dump       同时写出fullDump.dmp
--no-image        实时模式下跳过Minecraft.Windows.exe.image.bin
--no-entries      跳过每个vtable函数指针的RVA
--image <file>    回放已捕获的image.bin
--base <addr>     --image使用的运行时基址
--version <text>  镜像回放时记录的版本字符串
--help            显示参数
```

使用`--image`时必须同时提供`--base`。

## 输出

```text
output/
  offsets.json
  classes.json
  classes.hpp
  sdk.hpp
  function_signatures.json
  member_offsets.json
  pointer_chains.json
  fullDump.json
  globals.json
  vtables.json
  Minecraft.Windows.exe.image.bin
  fullDump.dmp
  run.log
```

只有使用`--full-dump`时才会写出`fullDump.dmp`。实时模式默认写出`Minecraft.Windows.exe.image.bin`，使用`--no-image`可以跳过它。这两个文件都可能很大。

JSON文件包含模块信息、RTTI类、vtable、RIP-relative全局引用、函数入口RVA、成员偏移候选和指针链候选。`sdk.hpp`和`classes.hpp`包含生成的C++辅助代码。

成员偏移、函数签名和指针链来自静态x64分析，结果只对应当前捕获的构建版本。使用前需要拿运行时对象数据核对。调用函数时还要确认对象类型和ABI。

每次运行都会替换`output\`中的文件。镜像回放使用捕获的镜像和记录的基址，然后重新写出分析结果。

部分NetEase版本只暴露引擎的一部分RTTI。目前找到的名称大多来自UI层。
