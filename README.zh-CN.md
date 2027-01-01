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
  semantic_index.json
  world_chain.json
  call_chains.json
  fullDump.json
  globals.json
  vtables.json
  Minecraft.Windows.exe.image.bin
  fullDump.dmp
  run.log
```

只有使用`--full-dump`时才会写出`fullDump.dmp`。实时模式默认写出`Minecraft.Windows.exe.image.bin`，使用`--no-image`可以跳过它。这两个文件都可能很大。

JSON文件包含模块信息、RTTI类、vtable、RIP-relative全局引用、函数入口RVA、成员偏移候选和指针链候选。`sdk.hpp`和`classes.hpp`包含生成的C++辅助代码。

`semantic_index.json`会进一步输出世界和维度、实体和玩家、方块、物品、容器、背包、物理、相机、UI、渲染、输入、网络、脚本、资源、音频和平台代码的语义候选。它综合RTTI名称、非执行段中的ASCII/UTF-16字符串引用、vtable归属和直接/RIP-relative调用边。

所有分析输出都统一带有`resultStatus: "candidate"`和`validated: false`。这是有意设计：工具只做静态镜像分析，不证明实时对象指针链、玩家/容器/背包对象、渲染入口、输入调用链或可直接调用的ABI。

`world_chain.json`是覆盖全部运行时分类的候选命中索引：世界、实体、玩家、方块、物品、容器、背包、渲染、相机、UI、输入、网络、物理、脚本、资源、音频和平台代码都会进入其中。它不是已经验证过的玩家链或世界指针链。`call_chains.json`保存候选调用边，以及从分类函数开始向下展开的有限深度图遍历。

`semantic_index.json`、`function_signatures.json`、`member_offsets.json`、`pointer_chains.json`、`classes.json`、`globals.json`和`vtables.json`遵循同一规则。它们都是绑定当前构建版本的静态候选；`sdk.hpp`和`classes.hpp`是生成的候选辅助代码，不是已验证SDK。每个类、字段、函数、链、渲染/输入入口、对象类型和ABI都需要对照镜像与实时进程核验后再使用。

每次运行都会替换`output\`中的文件。镜像回放使用捕获的镜像和记录的基址，然后重新写出分析结果。

部分NetEase版本只暴露引擎的一部分RTTI。目前找到的名称大多来自UI层。
