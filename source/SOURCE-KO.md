# L4 Unify v2.8 개발자 안내

운영 주소와 Sites 식별자는 제거했습니다. 콘솔 주소는 l4-console.example.invalid, 두 연결 대상은 문서용 대역에서 선택했습니다. 이 보관본은 운영 환경에 바로 덮어쓰는 배포 패키지가 아닙니다. 운영 등록 자료, 계정, 지문, 수집 결과와 실장비용 실행 패키지는 제외했습니다. [오프라인 발표 데모](../docs/presentation.md)는 예제 데이터만 사용합니다.

## 오프라인 검사

저장소 최상위에서 `cd source`를 실행한 다음 아래 명령을 사용합니다. 웹 검사는 Node.js 22.13 이상과 npm을 사용하며, 의존성 설치에는 인터넷 연결이 필요합니다.

```sh
python -I -B -X utf8 -m unittest discover -s connector/lab-ro -p "test_*.py"
node scripts/prepare-offline.mjs
npm run install:ci
node --test "tests/*.test.mjs"
npx --no-install tsc --noEmit
```

관리 PC 연결 프로그램의 추가 테스트는 별도 Python 가상 환경에서 실행하세요. OpenSSL 명령을 사용할 수 있어야 합니다. 아래 검사는 임시 파일과 로컬 모의 서버를 사용합니다.

```sh
python -m pip install -r connector/requirements-capture.txt -r connector/requirements-backup.txt -r connector/requirements-ucs.txt
python -B -X utf8 -m unittest discover -s tests -p "test_*.py"
```

## 프로젝트 구조

- 웹 앱은 app, lib, db, worker 폴더를 사용합니다. 드리즐 마이그레이션은 drizzle에 있습니다. DB와 시연용 샘플은 구분합니다.
- 관리 PC의 Python 모듈은 connector에 있습니다. connector/lab-ro는 상위 connector의 모듈 네 개를 SHA-256으로 대조합니다.
- 소스 보관본에서는 Python 3.10 이상으로 `python -I -B -X utf8 -m unittest discover -s connector/lab-ro -p "test_*.py"`를 실행합니다. 오프라인 테스트에 실장비 계정은 필요하지 않습니다.
- 웹 테스트 전에는 이 폴더에서 `node scripts/prepare-offline.mjs`를 실행합니다. 로컬 검사용 호스팅 예시 파일을 만들며 이미 있는 설정은 유지합니다. 예시 파일은 배포용이 아닙니다.
- 별도 배포 시 해당 비공개 프로젝트에 맞춰 호스팅 설정, 인증 경계, 허용 장비 및 고정 지문을 검토해야 합니다. 도메인 치환 후에는 변경된 모듈의 해시도 다시 계산해야 합니다. 운영 환경의 장비 연결 파일과 인증서는 이 저장소에 올리지 마세요.
- 원본 실행기는 Launcher.cs를 사용합니다. 실행용 ZIP과 컴파일한 실행 파일은 별도 비공개 배포에서 관리합니다.
