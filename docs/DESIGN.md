# ctwatch · 设计说明

## 定位
对 CT 日志新增证书做域名仿冒检测（编辑距离 + 同形字替换）、通配符证书和异常签发者发现。

## 核心机制
examp1e.com / rnicrosoft.com 判 CW002 critical；*.example.com 判 CW001；Unknown CA 判 CW003

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
接入 crt.sh / CT streaming API；OCSP 状态核验；自动生成 takedown 证据包
