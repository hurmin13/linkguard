# 관리 PC 연결 구조

브라우저에서 비공개 사이트를 열면 현재 로그인한 사용자와 계정별 관리 범위를 서버가 확인합니다. 장비 연결 화면에서 총괄 관리자가 관리 주소와 포트를 지정하고 장비별 연결 파일을 발급합니다. 이 파일은 개인 장비 계정이나 암호를 포함하지 않지만 서명용 대칭 키를 포함하므로 신뢰된 운영 PC에서만 취급해야 합니다.

## 수집 및 변경

1. 연결 프로그램은 127.0.0.1의 18741 포트와 전용 패킷 캡처 모드의 18742 포트에서 지정된 사이트 Origin의 요청만 받습니다. 관리 PC에서 입력한 자격 증명을 사용하며 브라우저로 전달하지 않습니다.
2. 브라우저가 로컬 프로그램에 일회성 난수를 요청합니다. 서버는 로그인·권한·장비·작업 종류·멤버 리비전을 확인하고 D1 트랜잭션에서 작업 잠금과 이력을 생성합니다.
3. 장비, 관리 주소, 포트, 작업 ID, 만료 시각과 난수를 포함한 요청에 HMAC-SHA256 서명을 붙입니다. 변경 요청에는 서비스와 멤버 식별자 및 변경 전후 상태가 추가됩니다. 브라우저는 요청과 서명을 중계합니다.
4. 연결 프로그램은 키, 대상, 시간, 일회성 난수를 검증합니다. HTTPS로 현재 구성을 조회하고 멤버별 경로를 직접 생성합니다. 외부 URL, 임의 API 경로 또는 셸 명령을 작업으로 받지 않습니다. 서비스 참조와 남은 정상 활성 멤버를 재확인한 뒤 단일 멤버만 변경합니다. 다시 조회한 관리 상태가 일치해야 성공으로 처리합니다.
5. 응답에는 별도 서명 문맥을 사용합니다. 콘솔은 사용자와 작업 ID, 서명, 스키마, 대상, 관리 상태를 확인합니다. 변경 후 재조회에 실패하면 성공으로 기록하지 않습니다. 마지막으로 확인된 수집본과 실패 또는 미확인 이력은 보존됩니다.
6. API 비밀번호는 연결 프로세스 메모리에 남고, 장비별 서명 키는 비공개 DB와 발급된 파일에 저장됩니다. 연결 프로그램을 실행하는 OS 사용자와 관리자 권한을 가진 사람은 신뢰 주체입니다. 재발급 후에는 기존 프로세스를 닫고 최신 파일만 사용하세요.

콘솔과 장비 관리망 양쪽에 접근 가능한 운영 PC가 필요합니다. 사이트 외부에서 사내 관리망으로 직접 진입하는 방식은 사용하지 않습니다. 로컬 네트워크 권한을 제공하지 않는 브라우저나 조직 정책으로 루프백 호출이 차단된 환경에서는 콘솔 중계가 동작하지 않습니다. 이 경우 Check.cmd로 관리 API만 독립적으로 진단할 수 있습니다. 브라우저가 닫힌 상태에서 수행되는 무인 수집은 포함하지 않습니다.

## 운영 검증 범위

지원 리소스와 제약은 [관리 PC 가이드](../connector/README-KO.txt)를 참조하세요. 장비 버전별 계정 인증, 응답 필드, 실제 활성 장비, 공유 그룹 및 세션 영향, 영구 저장 정책은 배포 환경에서 대조해야 합니다. 현재 통합 테스트는 가상 HTTPS 응답을 사용합니다.

## 구현 참고 자료

- [F5 iControl REST Pool Member](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_pool_members.html)
- [Radware Alteon 공식 Ansible 모듈](https://github.com/Radware/radware_alteon_modules) 및 [Python SDK의 Enhanced REST 테이블](https://pypi.org/project/alteon-sdk/)
- [A10 aXAPI 서비스 그룹 멤버](https://documentation.a10networks.com/ACOS-Docs/axapi/521p4/slb_service_group_member.html)
- [NetScaler NITRO 서비스 그룹](https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/servicegroup.html)

## 운영 분석

- 서비스 맵과 일괄 정책 점검은 계정에 할당된 서비스만 분석합니다. IP가 같은 항목은 참고 대상이며 동일 서버라고 단정하지 않습니다.
- 이벤트 센터는 현재 수집 결과와 최근 60회 중 24시간 내의 HA 역할 변화를 분석합니다. 장비가 끊기거나 수집이 지연되면 과거 멤버를 현재 장애로 중복 집계하지 않습니다. 임계치 및 확인 상태는 환경과 계정별로 브라우저에 보관합니다.
- 비교 기준은 장비별 1개입니다. 총괄 관리자가 저장할 때 서버가 수집본으로 다시 구성하고 요청 해시와 직전 기준 ID를 확인합니다. 장비 전체의 조회 권한이 있는 계정만 기준을 읽습니다. 갱신 전에 이전 기준을 JSON으로 보관할 수 있습니다. 연결 초기화 시 종전 기준도 정리합니다.
- GET /api/monitoring?source=live&format=json 은 로그인 세션으로 접근하며 서비스별 상태와 성능을 반환합니다. format=prom 은 정상 수집본의 지표를 Prometheus 형식으로 제공합니다. 외부 무인 수집기에는 계정 인증값을 공유하지 말고 앞서 설명한 관리 PC textfile 수집을 사용합니다. 관리 PC 지표 파일은 웹 조회 권한으로 필터링되지 않습니다.
- 실장비 집계가 누락된 통계를 0으로 간주하지 않습니다. 최근 두 수집 사이의 평균 전송률은 카운터가 감소하거나 간격이 1초 미만 또는 15분 초과이면 계산하지 않습니다. NetScaler의 동일 LB vServer가 여러 그룹에 연결된 경우 시계열 합계에서는 한 번만 집계합니다.
- 연결 프로그램은 같은 브라우저 세션에서 호출한 수집을 처리합니다. 장비에 설정 정책을 일괄 배포하거나 HA 전환, 복구, 펌웨어 업데이트를 수행하지 않습니다.

### 지표 참고 자료

- [F5 iControl REST의 가상 서버 통계](https://community.f5.com/t/icontrol-rest-cookbook-virtual-server-ltm-virtual/68217)
- [A10 AXAPI 가상 서버 포트 통계](https://documentation.a10networks.com/ACOS-Docs/axapi/601/slb_virtual_server_port_stats.html)
- [NetScaler LB vServer 통계](https://developer-docs.netscaler.com/en-us/adc-nitro-api/current-release/statistics/lb/lbvserver.html)
- [windows_exporter textfile](https://github.com/prometheus-community/windows_exporter/blob/main/docs/collector.textfile.md)
