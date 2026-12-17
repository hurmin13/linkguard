"use client";
import { useId, useRef, useState } from "react";
import {
  Check,
  Copy,
  ExternalLink,
  Globe2,
  SlidersHorizontal,
  SquareTerminal,
} from "lucide-react";
import type { Account, Device } from "@/lib/types";
import {
  connectionLinks,
  defaultPorts,
  validPort,
  validUser,
  type PortOptions,
} from "@/lib/device-access";

export function DeviceAccess({
  device,
  account,
  preview,
}: {
  device: Device;
  account: Account;
  preview: boolean;
}) {
  const [options, setOptions] = useState(() => defaultPorts(device));
  const [expanded, setExpanded] = useState(false);
  const [notice, setNotice] = useState("");
  const commandRef = useRef<HTMLInputElement>(null);
  const panel = useId();
  const { blocked, https, ssh, command } = connectionLinks(
    device,
    account,
    preview,
    options,
  );
  function change(key: keyof PortOptions, value: string) {
    setOptions({ ...options, [key]: value });
    setNotice("");
  }
  async function copy() {
    if (!command) return;
    try {
      await navigator.clipboard.writeText(command);
      setNotice("명령을 복사했습니다.");
    } catch {
      commandRef.current?.select();
      setNotice("명령을 선택했습니다. Ctrl+C 또는 ⌘C로 복사하세요.");
    }
  }
  const webContent = (
    <>
      <Globe2 size={17} />
      HTTPS <ExternalLink size={14} />
    </>
  );
  const sshContent = (
    <>
      <SquareTerminal size={17} />
      SSH
    </>
  );
  const invalidPort = !validPort(options.https) || !validPort(options.ssh);
  const invalidUser = !validUser(options.user);
  return (
    <section className="device-access" aria-label="장비 바로 접속">
      <div className="access-links">
        {https ? (
          <a
            className="btn primary"
            href={https}
            target="_blank"
            rel="noopener noreferrer"
            referrerPolicy="no-referrer"
            title={https}
            aria-label="HTTPS 접속 (새 탭)"
          >
            {webContent}
          </a>
        ) : (
          <button className="btn primary" disabled>
            {webContent}
          </button>
        )}
        {ssh ? (
          <a
            className="btn access-ssh"
            href={ssh}
            rel="noreferrer"
            referrerPolicy="no-referrer"
            title={ssh}
            aria-label="SSH 접속 (외부 앱)"
            onClick={() => {
              setExpanded(true);
              setNotice("");
            }}
          >
            {sshContent}
          </a>
        ) : (
          <button className="btn" disabled>
            {sshContent}
          </button>
        )}
        {!blocked && (
          <button
            type="button"
            className="text-btn access-settings"
            aria-expanded={expanded}
            aria-controls={panel}
            onClick={() => {
              setExpanded(!expanded);
              setNotice("");
            }}
          >
            <SlidersHorizontal size={15} />
            접속 옵션
          </button>
        )}
      </div>
      {blocked ? (
        <p className="access-note">{blocked}</p>
      ) : (
        <>
          <p className="access-note">
            관리망에 연결된 PC에서 장비 계정으로 로그인하세요.
          </p>
          <div id={panel} hidden={!expanded} className="access-panel">
            <div className="access-fields">
              <label>
                HTTPS 포트
                <input
                  inputMode="numeric"
                  autoComplete="off"
                  maxLength={5}
                  value={options.https}
                  aria-invalid={!validPort(options.https)}
                  onChange={(e) => change("https", e.target.value)}
                />
              </label>
              <label>
                SSH 포트
                <input
                  inputMode="numeric"
                  autoComplete="off"
                  maxLength={5}
                  value={options.ssh}
                  aria-invalid={!validPort(options.ssh)}
                  onChange={(e) => change("ssh", e.target.value)}
                />
              </label>
              <label>
                SSH 사용자명 <span>(선택)</span>
                <input
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  maxLength={64}
                  placeholder="장비 계정"
                  value={options.user}
                  aria-invalid={invalidUser}
                  onChange={(e) => change("user", e.target.value)}
                />
              </label>
            </div>
            {invalidPort && (
              <p role="alert">포트에 1부터 65535 사이의 정수를 입력하세요.</p>
            )}
            {invalidUser && (
              <p role="alert">
                사용자명은 영문, 숫자, 밑줄로 시작하고 마침표와 하이픈을 포함할
                수 있습니다.
              </p>
            )}
            <p className="access-note">
              입력한 값은 이 창을 닫으면 초기화됩니다.
            </p>
            {command && (
              <div className="access-command">
                <p>SSH 앱이 열리지 않으면 아래 명령을 터미널에서 실행하세요.</p>
                <div>
                  <input
                    ref={commandRef}
                    aria-label="SSH 접속 명령"
                    spellCheck={false}
                    readOnly
                    value={command}
                    onFocus={(e) => e.currentTarget.select()}
                  />
                  <button
                    type="button"
                    className="btn compact"
                    onClick={copy}
                    aria-label="SSH 명령 복사"
                  >
                    {notice === "명령을 복사했습니다." ? (
                      <Check size={15} />
                    ) : (
                      <Copy size={15} />
                    )}
                    복사
                  </button>
                </div>
                <p role="status">{notice}</p>
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
