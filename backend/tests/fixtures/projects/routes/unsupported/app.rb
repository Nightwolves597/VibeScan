# Sinatra app of the unsupported fixture (VibeScan golden fixture). Never run it.
require 'sinatra'

get '/' do
  'hello'
end

post '/login' do
  params[:password] == 'hunter2' ? 'ok' : halt(401)
end
