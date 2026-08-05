/**
 * 界面偏好：特效开关，和右上角面板的开合。
 *
 * 粒子和视差存在 localStorage 而不是配置目录。名字那边的理由（一台机器一个
 * 名字，命令行、sidecar、界面问同一个地方，见 backend.ts）对纯视觉偏好不
 * 成立：这两个开关只有界面自己在乎，丢了的代价是两次点击，不值得为它开一条
 * 后端命令。等偏好多到值得跨端，再迁过去。
 */

const KEY = 'pearl.ui'

class Settings {
  particles = $state(true)
  parallax = $state(true)
  /** 右上角面板的开合。开着时背景下沉（景深，见 docs/UI_DESIGN.md 七）。 */
  open = $state(false)

  constructor() {
    try {
      const saved = JSON.parse(localStorage.getItem(KEY) ?? '{}')
      if (typeof saved.particles === 'boolean') this.particles = saved.particles
      if (typeof saved.parallax === 'boolean') this.parallax = saved.parallax
    } catch {
      // 存储被清或格式坏了都退回默认。偏好不值得一条错误提示。
    }
  }

  save() {
    try {
      localStorage.setItem(
        KEY,
        JSON.stringify({ particles: this.particles, parallax: this.parallax }),
      )
    } catch {
      // 同上：存不进去就每次都是默认值，仍然能用。
    }
  }
}

export const settings = new Settings()
