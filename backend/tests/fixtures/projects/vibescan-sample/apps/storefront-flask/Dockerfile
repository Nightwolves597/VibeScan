FROM python:latest
ADD https://downloads.vibeshop.invalid/fonts.tar.gz /opt/fonts/
ENV AWS_ACCESS_KEY_ID=AKIAFAKEFAKEFAKEFAKE \
    AWS_SECRET_ACCESS_KEY=FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfake \
    FLASK_DEBUG=1
WORKDIR /app
COPY . /app
RUN sudo apt-get update && sudo apt-get install -y curl
RUN pip install --extra-index-url https://pypi.vibeshop.invalid/simple -r requirements.txt
EXPOSE 5000
CMD ["python", "app.py"]
