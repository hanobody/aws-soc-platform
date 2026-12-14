import { Typography } from "antd";

// 表格单元格里的单行文本：超出列宽显示省略号，悬停看全文。
// 配合 <Table tableLayout="fixed"> 使用，避免长文本撑开或挤压其他列。
export function CellText({ children, tooltip, secondary = false }) {
  return (
    <Typography.Text
      type={secondary ? "secondary" : undefined}
      style={{ display: "block", width: "100%", ...(secondary ? { fontSize: 12 } : {}) }}
      ellipsis={{ tooltip: tooltip || children }}
    >
      {children}
    </Typography.Text>
  );
}
