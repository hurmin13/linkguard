# L4 Unify 2.8

[소스 보관 범위와 오프라인 검증](SOURCE-KO.md)

멀티벤더 L4 가상 서비스와 서버를 조회하고 계정 권한에 따라 멤버의 관리 상태를 변경하는 비공개 웹 콘솔입니다.

- [관리 PC 준비와 장비별 사용 가이드](connector/README-KO.txt)
- [연결 구조와 제한](docs/production-integration.md)
- [GitHub Shadcn Admin](https://github.com/satnaing/shadcn-admin)의 대시보드와 사이드바 구성, 검색 및 테마 전환을 참고했습니다. UI는 이 프로젝트에서 별도 구현했습니다. [참고 프로젝트의 MIT 라이선스](docs/shadcn-admin-LICENSE.txt)

## 패킷 캡처

모니터링 → 패킷 캡처에서 데모 또는 파일 열기를 사용합니다. 브라우저가 PCAP 및 PCAPNG 원본을 처리합니다. 파일당 32 MiB까지 열고 최대 50,000개 패킷을 표시합니다. 데모는 TCP 연결, 반복된 SYN, RST 등을 담은 합성 PCAP입니다. 표시 필터를 적용해도 원본 다운로드는 전체 파일을 보존합니다.

총괄 관리자는 장비 관리에서 F5 또는 Alteon 장비를 선택해 캡처 화면을 열 수 있습니다. 실장비 수집은 관리 PC에서 Start-Capture.cmd로 허용한 대상만 지원합니다. 전용 포트 18742로 기존 백업과 병행할 수 있습니다. 수집 시간은 1분(기본), 5분, 10분, 30분, 60분 중 선택합니다.

| 장비 | 제어 | 결과 |
| --- | --- | --- |
| BIG-IP TMOS | SSH로 시간과 패킷 수를 제한한 tcpdump 실행 | 관리 PC로 직접 수신 |
| Alteon ADC | /maint/pktcap/data의 cur, capture, stop 사용 | 장비에 보관 후 파일 열기 또는 별도 SCP 서버로 putcap 후 SFTP로 수신 |

AlteonOS 33.0.15.0의 데이터 포트 메뉴를 기준으로 구현했습니다. 관리 PC가 시간에 맞춰 중지 명령을 보내므로 SSH 연결을 유지하세요. 자동 반출은 기본으로 꺼져 있습니다. 실제 6024의 펌웨어와 CLI 응답, SCP 서버는 별도 확인이 필요합니다. [관리 PC 가이드](connector/README-KO.txt)에 사용 조건과 주의사항을 정리했습니다.

## 구성 자동 백업

총괄 관리자는 ‘구성 자동 백업’에서 F5 BIG-IP와 Radware Alteon을 함께 선택해 즉시 백업, 매일·매주 예약, 최신 파일 재검증을 요청할 수 있습니다. 벤더를 필터링하면 해당 장비만 일괄 선택됩니다. 시작하려면 [관리 PC 가이드](connector/README-KO.txt)에 따라 Start-Backup.cmd를 실행하세요.

| 대상 | 허용 입력 | 수집 방식 | 보관 파일 |
| --- | --- | --- | --- |
| BIG-IP TMOS | UCS | HTTPS로 UCS 생성 시 암호화 요청 후 SFTP 수신 | F5_장비식별값 폴더의 .ucs와 .ucs.sha256 |
| Alteon ADC | DUMP | SSH 대화형 CLI에서 /c/dump 실행 | ALT_장비식별값 폴더의 평문 .cfg와 .cfg.sha256 |

기존 F5 연결 JSON과 백업 폴더 전체를 유지하면 이전 로컬 예약과 이력을 이어서 사용합니다. 기본 경로는 L4_Backups이며 프로그램 옆에 UCS_Backups가 있으면 우선 사용합니다. NAS의 기존 경로는 --backup-dir로 지정하세요. 이전 F5 전용 API와 실행 파일도 유지합니다.

Alteon 구성 본문은 웹에 보내지 않습니다. 스크립트 시작과 끝, 설정 구문, 파일 크기, SHA-256을 확인합니다. 평문 파일에 민감 정보가 있을 수 있으므로 접근을 통제하고 저장소 암호화를 적용하세요. 인증서·개인키 및 별도 복구 자료를 따로 관리하세요. 6024 30.x 실장비에서는 SSH 호스트 키와 CLI 프롬프트, 출력 형식, 별도 복구 절차를 먼저 점검하세요.

웹은 서명한 요청과 제한된 결과 정보만 중계합니다. 브라우저를 닫아도 관리 PC에서 예약이 계속됩니다. 관리 PC를 종료하거나 프로세스를 재시작한 뒤에는 장비 계정과 F5 복구 암호를 다시 입력해야 합니다. 연결 해제 또는 키 재발급 전 모든 실행 PC에서 예약을 끄고 프로그램을 종료하세요. 파일 크기 및 SHA-256 검사는 장비 복원 테스트와 구분합니다. F5OS 호스트 백업과 자동 복원은 포함하지 않습니다.

## OS 통합 관리

F5, Alteon, A10과 NetScaler의 수집 응답에서 지원되는 버전 필드를 읽어 인벤토리에 표시합니다. API와 권한에 따라 미수집으로 표시될 수 있습니다. 총괄 관리자는 별도 OS 모드로 허용한 BIG-IP 장비에 기본 ISO 한 개를 일괄 전송할 수 있습니다. 관리 PC 폴더, SHA-256 파일과 전송 절차는 [관리 PC 가이드](connector/README-KO.txt)를 참고하세요. 설치·재부팅 명령은 제공하지 않습니다. 테스트는 모의 HTTPS 장비와 임시 바이트를 사용합니다.

## 관리 주소 바로 접속

실장비 상세에서 HTTPS는 PC 브라우저의 새 탭으로, SSH는 운영체제에 등록한 ssh:// 처리 앱으로 연결됩니다. 연결 프로그램을 실행하지 않아도 관리 주소에 도달할 수 있는 PC에서 이용할 수 있습니다. 기본 포트는 등록된 관리 HTTPS 포트(미설정 시 443)와 SSH 22입니다. 접속 옵션 변경은 열린 창에서만 유효합니다. SSH 링크를 지원하는 앱이 없으면 접속 명령을 복사해 OpenSSH 클라이언트에서 실행하세요.

버튼은 총괄 관리자와 장비 전체가 할당된 운영자에게 활성화됩니다. 데모, 권한 미리보기, 조회자와 서비스 단위 권한에서는 사용할 수 없습니다. 링크는 장비 주소를 여는 기능으로 장비 자체의 인증, 접근 제어, 감사 정책이 적용됩니다. 콘솔은 비밀번호를 받지 않으며 접속 성공 여부를 판별하지 않습니다.

## 벤더 간 구성 마이그레이션

총괄 관리자 메뉴에서 마지막 수집본, 저장해 둔 비교 기준, 구성 비교 JSON, Alteon CLI 텍스트 또는 BIG-IP bigip.conf의 일부 L4 객체를 분석합니다. 예제는 가상의 주소만 사용합니다. 예제의 Alteon 9999 서비스는 누락된 그룹을 식별하는 테스트용입니다. 파일은 브라우저에서만 처리하며 페이지 전환 시 폐기합니다. 개인키, 계정, 인증 토큰을 포함하지 않는 덤프를 준비하세요.

- 정상 운영 중에는 ‘구성 비교’에서 기준을 저장하고 외부에 원본 장비 백업을 따로 보관합니다. 장애 시에는 저장된 서비스와 멤버, 원본 백업 시각과 변경 이력을 대조합니다. 현재 수집본은 장비가 응답하지 않아도 마지막 성공본이 남아 있어야 사용할 수 있습니다. 구성 기준의 시각은 저장 시점입니다.
- 계획 교체 시에는 대상 장비에서도 수집 후 비교합니다. 동일 VIP와 포트는 생성에서 제외하고 멤버 주소, 포트와 ENA/DIS 차이를 제공합니다. 알려진 이름과 ID만 비교할 수 있습니다. 장비 전체 객체 중복과 수용량을 별도 확인하세요.
- 단일 IPv4의 고정 TCP/UDP 서비스와 호스트 멤버를 지원합니다. Alteon 초안은 TCP 및 서비스당 단일 Real Port만 허용합니다. 여러 서비스에서 공유되는 그룹은 서비스별 그룹으로 분리합니다. 알고리즘과 포트 추정, 정책 의존성은 판정 근거에 표시합니다. 파서가 인식하는 구문은 제한되어 있으므로 원본 서비스 수와 비교해야 합니다.
- F5 tmsh 및 Alteon CLI는 비활성 VIP의 검토용 텍스트입니다. A10과 NetScaler는 검토용 객체 묶음을 JSON으로 내보냅니다. 장비 API 요청이나 실행 파일이 아닙니다. 변환 결과에는 세션, 인증서, IPS/ACL, HA, VLAN과 라우팅, 사용자 정책, SNAT, 지속성, 헬스 체크 등이 포함되지 않습니다.
- 텍스트 및 JSON 모두 격리한 테스트 장비에서 대상 버전별 검증이 필요합니다. 특히 Alteon 6024 OS 30.x와 BIG-IP TMOS 17.5.1.3의 실기 검증은 별도로 수행해야 합니다. rSeries의 F5OS 플랫폼 설정은 범위 밖입니다. 검증 결과는 전환 점검표와 보고서로 보관하세요.

## 빌드와 점검

Node 22.13 이상, Python 3.10 이상 및 로컬 HTTPS 통합 테스트용 OpenSSL이 필요합니다.

```sh
npm ci
python scripts/pack-connector.py
node node_modules/typescript/bin/tsc --noEmit
npm run build
node --experimental-strip-types --test tests/policy.test.mjs tests/operations.test.mjs tests/migration.test.mjs tests/device-access.test.mjs tests/software.test.mjs tests/backup.test.mjs tests/packets.test.mjs
python tests/test_metrics.py
python tests/test_software.py
python -m pip install -r connector/requirements-backup.txt
python tests/test_capture.py
python tests/test_alteon_capture.py
python tests/test_ucs.py
python tests/test_alteon_dump.py
python tests/atomicity.py
node --experimental-strip-types tests/integration.mjs
```

통합 테스트는 격리된 Worker 및 D1 인스턴스를 만들고 기존 마이그레이션을 적용합니다. 가상 HTTPS 장비와 연결 프로그램, 서명 검증 및 권한 검사를 함께 확인합니다. 운영 데이터와 실제 장비를 사용하지 않습니다.

개발 DB에는 drizzle의 SQL을 순서대로 한 번씩 적용합니다. 호스팅 환경에서는 마이그레이션과 인증을 플랫폼이 처리합니다. 사이트는 소유자 전용으로 초기화되며 최초 인증 방문자가 총괄 관리자가 됩니다. 다른 계정은 콘솔에서 등록한 이메일과 플랫폼의 최초 로그인 ID를 연결합니다. 콘솔에 등록하는 것만으로는 사이트 접근 권한을 부여하지 않습니다.

기존 데모 정보와 작업 내역은 유지됩니다. 데모 계정 미리보기에서는 실장비 수집 및 변경 요청이 거부됩니다. 새 장비를 등록한 다음 장비 연결에서 연결 파일을 내려받으세요.
