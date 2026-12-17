import type { Metadata } from "next";
import "./globals.css";
import "./operations.css";
import "./migration.css";
import "./software.css";
import "./backups.css";
import "./capture.css";

export const metadata: Metadata = {
  title: "L4 Unify · 통합 네트워크 관리",
  description: "멀티벤더 L4 통합 조회, 서버 운영 및 계정별 권한 관리 콘솔",
  icons: {
    icon: "/favicon.svg",
    shortcut: "/favicon.svg",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="ko">
      <body className="antialiased">{children}</body>
    </html>
  );
}
