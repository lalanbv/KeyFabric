# KeyNexus
暴露可接管的 API Key 配置入口，供 KeyScout 等外部组件发现并接管。(Exposes a controllable API Key entry point for external takeover. The host side of the KeyNexus / KeyScout pair.)
KeyNexus 是一个可复用的 SDK，用于在应用中暴露一个标准化的 API Key 配置入口。外部系统可通过该入口注入或替换密钥，从而接管应用的凭证配置，无需修改应用代码。它是 KeyNexus / KeyScout 配对中的"枢纽"一侧。
