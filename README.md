# 🛡️ HealOps 보안 이벤트 대시보드

S-개발자 4기 토이프로젝트 — Streamlit 대시보드 + Docker + Kubernetes

## 📁 프로젝트 구조

```
healops-dashboard/
├── app.py                  # Streamlit 메인 앱
├── mock_data.json          # 보안 이벤트 더미 데이터 (10건)
├── requirements.txt        # Python 패키지 목록
├── Dockerfile              # 컨테이너 이미지 정의
├── .dockerignore
└── k8s/
    ├── deployment.yml      # Kubernetes Deployment (replicas: 1)
    └── service.yml         # Kubernetes NodePort Service
```

---

## Day 1 — 로컬 실행

```bash
# 패키지 설치
pip install -r requirements.txt

# 실행
streamlit run app.py
# → http://localhost:8501
```

---

## Day 2 — Docker 빌드 & Docker Hub 푸시

```bash
# 1. 이미지 빌드
docker buildx build -t healops-dashboard:latest .

# 2. 로컬 컨테이너 실행 확인
docker container run -d -p 8501:8501 --name healops --rm healops-dashboard:latest
# → http://localhost:8501

# 3. Docker Hub 푸시 (<username>을 본인 Docker Hub ID로 교체)
docker image tag healops-dashboard:latest <username>/healops-dashboard:latest
docker login
docker image push <username>/healops-dashboard:latest
```

---

## Day 3 — Kubernetes 배포

```bash
# 0. k8s/deployment.yml 의 image 필드를 본인 username으로 수정 후 진행

# 1. 클러스터 확인
kubectl get nodes

# 2. 배포
kubectl apply -f k8s/deployment.yml
kubectl apply -f k8s/service.yml

# 3. 상태 확인
kubectl get all
kubectl describe pod -l app=healops-dashboard

# 4. 포트포워딩으로 접근 (터미널 유지 필요)
kubectl port-forward service/healops-dashboard-svc 8501:8501
# → http://localhost:8501
```

---

## ⚠️ 자주 나오는 오류

| 오류 | 원인 | 해결 |
|---|---|---|
| 컨테이너 즉시 종료 | CMD 문자열 형식 | CMD JSON 배열로 작성 |
| push 권한 오류 | username 미적용 | `docker image tag` 로 변경 후 push |
| ImagePullBackOff | Hub 이미지 없음 | push 완료 후 재시도, YAML image 이름 확인 |
| 브라우저 접속 불가 | `--server.address` 누락 | Dockerfile CMD에 `--server.address=0.0.0.0` 추가 |
