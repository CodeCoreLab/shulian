// Shoelace 简体中文语言包（注册 zh-cn，匹配 <html lang="zh-CN">）。
// 仅补齐组件内部的悬浮提示 / 无障碍标签（显示密码、清空、关闭、加载等），不改任何组件属性或接口字段。
import { registerTranslation } from "./vendor/shoelace/chunks/chunk.TDEXDIPB.js";

registerTranslation({
  $code: "zh-cn",
  $name: "简体中文",
  $dir: "ltr",
  carousel: "轮播图",
  clearEntry: "清空",
  close: "关闭",
  copied: "已复制",
  copy: "复制",
  currentValue: "当前值",
  error: "错误",
  goToSlide: (slide, count) => `跳转到第 ${slide} 张，共 ${count} 张`,
  hidePassword: "隐藏密码",
  loading: "加载中",
  nextSlide: "下一张",
  numOptionsSelected: (num) => {
    if (num === 0) return "未选择选项";
    return `已选择 ${num} 项`;
  },
  previousSlide: "上一张",
  progress: "进度",
  remove: "移除",
  resize: "调整大小",
  scrollToEnd: "滚动到末尾",
  scrollToStart: "滚动到开头",
  selectAColorFromTheScreen: "从屏幕选择颜色",
  showPassword: "显示密码",
  slideNum: (slide) => `第 ${slide} 张`,
  toggleColorFormat: "切换颜色格式",
});
