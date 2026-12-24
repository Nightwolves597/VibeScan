# VibeShop product reviews (Sinatra). INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY.
require "sinatra"
require "sqlite3"
require "jwt"
require "yaml"
require "base64"
require "digest/md5"
require "open-uri"
require "openssl"

set :bind, "0.0.0.0"
set :sessions, true
set :session_secret, "FAKE-ruby-session-secret-0000"

DB = SQLite3::Database.new("reviews.db")
HMAC_SECRET = "FAKErubyJwtSecretDoNotUse0000VibeScan"

get "/reviews" do
  rows = DB.execute("SELECT body FROM reviews WHERE product_id = '#{params[:product]}'")
  "<h1>Reviews for #{params[:product]}</h1>" + rows.join("<br>")
end

post "/reviews/import" do
  data = YAML.load(request.body.read)
  cart = Marshal.load(Base64.decode64(request.cookies["cart"]))
  "imported #{data.size} / #{cart.size}"
end

post "/reviews/thumb" do
  system("convert #{params[:file]} -resize 64x64 thumb.png")
  `identify #{params[:file]}`
end

get "/reviews/calc" do
  eval(params[:expr]).to_s
end

get "/reviews/fetch" do
  URI.open(params[:url]).read
end

get "/reviews/back" do
  redirect params[:return_to]
end

post "/login" do
  digest = Digest::MD5.hexdigest(params[:password])
  token = JWT.encode({ user: params[:user], pw: digest }, "FAKErubyJwtSecretDoNotUse0000VibeScan", "HS256")
  unsigned = JWT.encode({ user: params[:user] }, nil, "none")
  { token: token, unsigned: unsigned }.to_json
end

get "/me" do
  payload, _header = JWT.decode(request.env["HTTP_AUTHORIZATION"], nil, false)
  payload.to_json
end

get "/avg" do
  total = params[:total].to_i
  (total / 0).to_s
end

def bank_client
  http = Net::HTTP.new("bank.vibeshop.invalid", 443)
  http.use_ssl = true
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE
  http
end
