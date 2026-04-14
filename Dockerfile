FROM python:3.11-slim

# 사용자 입력 차단 (실습 1일차 DEBIAN_FRONTEND 원칙과 동일)
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# requirements 먼저 복사 → pip install → 소스 복사
# 이렇게 하면 소스 변경 시 pip install 레이어를 캐시에서 재사용 가능
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8501

# 포그라운드 실행 필수 (실습 1일차 apachectl -D FOREGROUND와 동일한 원칙)
# CMD "streamlit run" 문자열 형식 → 컨테이너 즉시 종료됨
# CMD JSON 배열 형식으로 작성해야 포그라운드 실행 유지됨
CMD ["streamlit", "run", "app.py", \
     "--server.address=0.0.0.0", \
     "--server.port=8501"]
