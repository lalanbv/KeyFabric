# KeyScout
探查当前正在使用暴露密钥的 SDK，让外部接管变得简单。(Discovers SDKs exposing a takeover-ready API Key and makes external control effortless. The client side of the KeyNexus / KeyScout pair.)
KeyScout 是一个可复用的 SDK，用于发现当前正在使用"可接管 API Key 入口"的 SDK（如 KeyNexus），并定位其密钥配置位置。它让外部系统能够快速找到接管目标并完成凭证替换，适用于多实例、动态发现或运行时接管场景。它是 KeyNexus / KeyScout 配对中的"斥候"一侧。
