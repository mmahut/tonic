defmodule Network.Protocol.ChainSync.Pipeline do
  def next_request_count(low_mark, high_mark, in_flight, client_block_no, server_tip_block_no)
      when is_integer(low_mark) and is_integer(high_mark) and low_mark <= high_mark and
             is_integer(in_flight) and in_flight >= 0 do
    cond do
      is_integer(client_block_no) and is_integer(server_tip_block_no) and
          client_block_no + in_flight < server_tip_block_no ->
        if in_flight <= low_mark do
          needed = server_tip_block_no - client_block_no - in_flight
          min(high_mark - in_flight, needed)
        else
          0
        end

      in_flight == 0 ->
        1

      true ->
        0
    end
  end
end
