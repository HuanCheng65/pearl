/**
 * 平台判断。
 *
 * 只用来决定窗口按钮由谁画，所以不值得为它引一个插件：进程内的 WebView 的
 * User-Agent 说的就是当前系统，这个判断不会错到需要更可靠的来源。
 */

export const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window

export const isMac = typeof navigator !== 'undefined' && /Mac/i.test(navigator.userAgent)

/**
 * 窗口按钮是否由我们自己画。
 *
 * macOS 上不画。系统那三颜色的按钮是这个平台的语言，自己画一套只会丢掉悬停
 * 时的图标、长按弹出的分屏菜单和无障碍支持——看起来像，用起来不像。那边的做法
 * 是把标题栏变透明，让原生按钮浮在我们的画面上，我们只负责给它们让出位置。
 *
 * Windows 和 Linux 上画。那两个平台没有「透明标题栏」这回事，而自绘标题栏
 * 在这两边都是常见做法（VS Code、Discord、Steam 都是），不会读起来像坏了。
 */
export const drawsCaptionButtons = isTauri && !isMac
