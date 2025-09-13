#!/usr/bin/env ruby

EOL_REGEX = /\r?\n/

# TODO: document

# @param [String] msg
def debug(msg)
  return unless $debug
  $stderr.puts "!!: #{msg}"
end

# @param [String] error
def fatal(error)
  abort "Error: #{error}"
end

# @param [String] tool_name
def find_tool(tool_name)
  tool = `xcrun -f #{tool_name}`
  fatal("can't find #{tool_name} tool") unless tool
  result = '"' + tool.gsub(EOL_REGEX, '') + '"'
  debug "TOOL: #{tool_name} => #{result}"
  result
end

ATOS = find_tool('atos')
OTOOL = find_tool('otool')
LIPO = find_tool('lipo')
DWARFDUMP = find_tool('dwarfdump')

class Dump
  attr_accessor :lines, :trace_lines, :binary_images, :report_version,
                :default_arch, :os_version, :os_build,
                :dsym_search_paths, :user_dsyms

  def initialize
    @lines = []
    @trace_lines = []
    @binary_images = []
    @user_dsyms = []
    @dsym_search_paths = []
    @current_line = 0
    @error = nil
  end

end

class Section
  attr_reader :start, :end, :header

  def initialize(start, line_count, header)
    @start = start + 1
    @end = @start + line_count
    @header = header
  end

  def lines(dump)
    dump.lines[@start...@end]
  end
end

# @param [String] file
# @param [String] uuid
# @param [String] arch
# @return [bool]
def uuid_matches(file, uuid, arch)
  debug "matching UUID #{uuid} for arch #{arch} for file '#{file}'"
  `#{LIPO} "#{file}" -verify_arch #{arch}`
  return false unless $?.success?

  otool = "#{OTOOL} -arch #{arch} -l \"#{file}\" 2>/dev/null"
  debug "otool: #{otool}"
  otool_out = `#{otool}`
  otool_out.include?(uuid)
end

# @param [Object] dsym
def find_dwarf_file_mdls(dsym, dsym_uuid, architecture)
  mdls_cmd = "mdls -name com_apple_xcode_dsym_paths -raw -nullMarker '' \"#{dsym}\""
  debug "mdls: '#{mdls_cmd}'"
  mdls_out = `#{mdls_cmd}`.strip
  debug "mdls_out: '#{mdls_out}'"
  return nil if mdls_out.empty?

  dwarf_files = mdls_out.sub(/^\(/, '').sub(/\)$/, '').strip.split(/,\n/)
  dwarf_files.each do |df|
    df.strip!
    debug "mdls file: '#{df}'"
    df = df.sub(/^\s*"/, '')
    df = df.sub(/"\s*$/, '')
    dwarf_file = "#{dsym}/#{df.strip}"
    if uuid_matches(dwarf_file, dsym_uuid, architecture)
      debug "dwarf file: #{dwarf_file}"
      return dwarf_file
    end
  end

  nil
end

def find_dwarf_file_dwarfdump(dsym, dsym_uuid, architecture)
  cmd = "#{DWARFDUMP} -u --arch #{architecture} \"#{dsym}\" 2>/dev/null"
  debug "dwarfdump: #{cmd}"
  cmd_out = `#{cmd}`.strip
  debug "dwarfdump out: \n#{cmd_out}"
  return nil if cmd_out.empty?

  infos = cmd_out.split(EOL_REGEX)
  infos.each do |info|
    next unless info.include?(dsym_uuid)
    next unless /^[^\(]+\([^\)]+\)\s+(.*)$/ =~ info
    dwarf_file = $1.strip
    debug "dwarf file: '#{dwarf_file}'"
    return dwarf_file
  end

  nil
end


# @return [String]
def find_dwarf_file_by_uuid(user_dsyms, dsym_uuid, architecture)
  dsyms = user_dsyms.dup

  mdfind_cmd = "mdfind \"com_apple_xcode_dsym_uuids = #{dsym_uuid}\""
  debug "mdfind cmd: #{mdfind_cmd}"
  mdfind_out = `#{mdfind_cmd}`.strip
  debug "mdfind out: #{mdfind_out}"
  dsyms += mdfind_out.split(EOL_REGEX)

  dsyms.uniq!
  debug "searching dsyms:\n#{dsyms.join("\n")}"
  dsyms.each do |dsym|
    dwarf_file = find_dwarf_file_mdls(dsym, dsym_uuid, architecture) || find_dwarf_file_dwarfdump(dsym, dsym_uuid, architecture)
    return dwarf_file if dwarf_file
  end

  nil
end

class BinaryImage
  attr_reader :range_start, :range_end, :name, :path, :architecture, :dsym_uuid

  def initialize(range_start, range_end, name, path, architecture, dsym_uuid)
    @range_start = range_start
    @range_end = range_end
    @architecture = architecture
    @dsym_uuid = dsym_uuid
    @path = path
    @name = name
  end

  # @param [Array] search_paths
  # @return [String]
  def dwarf_file(search_paths, user_dsyms)
    return nil unless @dsym_uuid

    debug "========= searching for dsyms for #@name with UUID #@dsym_uuid, arch #@architecture"
    search_paths.each do |sp|
      dfs = Dir.glob("#{sp}/{#@name,*/#@name,#@path}*")
      dfs.each do |df|
        return df if uuid_matches(df, @dsym_uuid, @architecture)
      end
    end

    find_dwarf_file_by_uuid(user_dsyms, @dsym_uuid, @architecture)
  end
end


class TraceLine
  attr_reader :index, :address, :description_range

  def initialize(index, address, description_range)
    @index = index
    @address = address
    @description_range = description_range
  end
end

# @param [Dump] dump
# @param [String] file_name
def load_dump(dump, file_name)
  lines = []
  begin
    data = File.read(file_name)
    # Replace "NO-BREAK SPACE" (see Apple's symbolication script)
    # \xC2\xA0 == U+00A0
    data.gsub!(/\xc2\xa0/, "\n")
    lines = data.split(EOL_REGEX)
  rescue
    fatal($!)
    return
  end

  dump.lines = lines
end

# @param [Dump] dump
# @param [String] name_pattern section name regex
# @param [int] from index to search from in dump
# @return [Section] header value for one-line section or lines of multi-line section
def read_section(dump, name_pattern, from, multiline = false)
  section_regex = Regexp.compile("^#{name_pattern}:\s*(.*)$")
  lines = dump.lines
  (from...lines.size).each do |idx|
    line = lines[idx]
    match = section_regex.match(line)
    next unless match
    header = match[-1]
    return Section.new(idx, 0, header) unless multiline

    line_count = 0
    (idx + 1...lines.size).each do |i|
      line = lines[i]
      break if '' == line
      line_count += 1
    end

    return Section.new(idx, line_count, header)
  end

  nil
end


# @param [Dump] dump
# @param [String] version_string
def set_os_version(dump, version_string)
  if /\s([0-9\.]+)\s+\(Build (\w+)/ =~ version_string
    dump.os_version = $1
    dump.os_build = $2
  elsif /\s([0-9\.]+)\s+\((\w+)/ =~ version_string
    dump.os_version = $1
    dump.os_build = $2
  elsif /\s([0-9\.]+)/ =~ version_string
    dump.os_version = $1
    dump.os_build = ''
  else
    fail('can\'t parse OS version: ' + version_string)
  end
end

# Find additional symbols for symbolicating iOS system calls
# @param [String] ver
# @param [String] build
# @return [Array]
def get_dsym_search_paths(ver, build)
  ver_pattern = "{#{ver} (#{build}),#{ver},#{build}}"
  home = ENV['HOME']
  dirs = Dir.glob("{/System,,#{home}}/Library/Developer/Xcode/iOS DeviceSupport/#{ver_pattern}/Symbols*")
  xcodes = `mdfind "kMDItemCFBundleIdentifier == 'com.apple.dt.Xcode' || kMDItemCFBundleIdentifier == 'com.apple.Xcode'"`
  xcodes.each do |path|
    dirs += Dir.glob("#{path.strip}/Contents/Developer/Platforms/*.platform/DeviceSupport/#{ver_pattern}/Symbols*")
  end
  dirs.reject { |d| d.include? 'Simulator' }
end

# @param [Dump] dump
def parse_header(dump)
  rvs = read_section(dump, 'Report Version', 0)
  fatal('no report version found') unless rvs && rvs.header
  rv = rvs.header.to_i
  dump.report_version = rv

  ovs = read_section(dump, 'OS Version', 0)
  fatal('can\'t determine OS version') unless ovs
  set_os_version(dump, ovs.header)

  cts = read_section(dump, 'Code Type', 0)
  fatal('can\'t determine code type') unless cts
  code_type = cts.header.strip
  dump.default_arch = 'i386'
  if /^X86-64/ =~ code_type
    dump.default_arch = 'x86_64'
  elsif /^ARM/ =~ code_type
    dump.default_arch = 'armv7'
    dump.dsym_search_paths = get_dsym_search_paths(dump.os_version, dump.os_build)
  end
end

# @param [Dump] dump
# @param [Integer] address
def find_binary_idx(dump, address)
  dump.binary_images.each_with_index do |bi, idx|
    return idx if bi.range_start <= address && bi.range_end > address
  end

  nil
end


# @param [Dump] dump
def restore_last_exception_trace(dump)
  cur_line = 0
  es = read_section(dump, 'Last Exception Backtrace', cur_line, true)
  return unless es

  els = es.lines(dump)
  fatal('no backtrace information in last exception section') unless els.size > 0
  matches = els[0].scan(/0x([[:xdigit:]]+)/)
  fatal("wrong backtrace information format: #{els[0]}") if matches.size == 0
  trace_start = es.start
  lines = []
  address_width = dump.default_arch == 'x86_64' ? 16 : 8
  matches.each_with_index do |capture, idx|
    addr = capture[0].to_i(16)
    bin_idx = find_binary_idx(dump, addr)
    bin = bin_idx ? dump.binary_images[bin_idx] : nil
    bin_name = bin ? bin.name : '???'
    bin_addr = bin ? bin.range_start : 0
    lines << "%-3d %-30s\t0x%0#{address_width}x 0x%0#{address_width}x + %d" % [idx, bin_name, addr, bin_addr, addr - bin_addr]
  end
  dump.lines[trace_start..trace_start] = lines
end

# @param [Dump] dump
# @param [Array] trace_lines
def parse_trace_lines(dump, trace_lines)
  # this section contains trace restored from (0x12345 0x5465 ....) form
  es = read_section(dump, 'Last Exception Backtrace', 0, true)
  if es
    collect_trace_lines(es.lines(dump), es.start, trace_lines)
  end

  # parse thread sections
  cur_line = 0
  while (ts = read_section(dump, 'Thread\s+\d+(\s+(Highlighted|Crashed))?', cur_line, true))
    cur_line = ts.end + 1
    collect_trace_lines(ts.lines(dump), ts.start, trace_lines)
  end
end

# @param [Array] lines
# @param [Integer] line_offset
# @param [Array] result
def collect_trace_lines(lines, line_offset, result)
  lines.each_with_index do |line, idx|
    match = /^(\d+)\s+[^\s]+\s+(0x)?([[:xdigit:]]+)\s+(.*\s+\+\s+\d+)/.match(line)
    next unless match
    address = match[3].to_i(16)
    desc_start_end = match.offset(4)
    result << TraceLine.new(line_offset + idx, address, desc_start_end[0]...desc_start_end[1])
  end
end

# @param [String] arch
# @param [String] default_arch
def parse_architecture(arch, default_arch)
  arch = arch.strip
  arch.include?('.') ? default_arch : arch # filter versions
end

# @param [String] uuid
# @return [String]
def parse_uuid(uuid)
  ul = uuid.length
  return uuid.upcase if ul == 36 # OS X style log with ready-to-use UUID
  return nil if ul != 32
  "#{uuid[0..7]}-#{uuid[8..11]}-#{uuid[12..15]}-#{uuid[16..19]}-#{uuid[20..-1]}".upcase # iOS style
end

# @param [Dump] dump
# @param [Integer] from_line
def parse_binary_images(dump, from_line)
  bin_section = read_section(dump, 'Binary Images', from_line, true)
  bls = bin_section.lines(dump)

  bins = []
  bls.each_index do |idx|
    bl = bls[idx]
# 0x7fff5fc00000 -     0x7fff5fc3bdef  dyld 132.1 (???) <DB8B8AB0-0C97-B51C-BE8B-B79895735A33> /usr/lib/dyld
# 0x335f7000 - 0x33f26fff  WebCore armv7  <29cc251f63fe3a9eb16e96742b88ac4f> /System/Library/PrivateFrameworks/WebCore.framework/WebCore
# capture groups: range start, range end, bundle name, arch or version, dSYM UUID, path
    match = /^\s*0x([[:xdigit:]]+)\s+-\s+0x([[:xdigit:]]+)\s+\+?([^\s]+)\s+(.+)\s+<(.*)>\s+(.*)$/.match(bl)
    next unless match

    rs = match[1].to_i(16)
    re = match[2].to_i(16)
    name = match[3]
    arch = parse_architecture(match[4], dump.default_arch)
    uuid = parse_uuid(match[5])
    path = match[6].strip
    fatal("can't parse UUID: #{match[5]}") unless uuid
    bin = BinaryImage.new(rs, re, name, path, arch, uuid)
    bins << bin
  end
  dump.binary_images = bins
end

# @param [Dump] dump
def parse_dump(dump)
  parse_header(dump)
  parse_binary_images(dump, 0)
  restore_last_exception_trace(dump)
  trace_lines = []
  parse_trace_lines(dump, trace_lines)
  dump.trace_lines = trace_lines
end


# @param [Dump] dump
# @param [BinaryImage] bin
# @param [Array] tls
def dump_symbolicate(dump, bin, tls)
  dsym_file = bin.dwarf_file(dump.dsym_search_paths, dump.user_dsyms)
  return unless dsym_file
  # trace line contains return address which is just after actual call
  # so we offset it by -1 to get the call itself
  addrs = tls.map { |tl| "0x#{ (tl.address - 1).to_s(16)}" }
  addrs_input = addrs.join(' ')
  cmd = "#{ATOS} -o \"#{dsym_file}\" -arch #{bin.architecture} -l 0x#{bin.range_start.to_s(16)} #{addrs_input} 2>/dev/null"
  debug "atos: #{cmd}"
  atos_out = `#{cmd}`
  debug "atos out: \n#{atos_out}"
  resolved = atos_out.split(EOL_REGEX)
  fatal("atos output size does not match input for #{bin.name}.\ninput: #{addrs_input}\noutput: #{resolved.join(' ')}") unless addrs.size == resolved.size
  resolved.each_with_index do |r, idx|
    next if /^\d/ =~ r # unresolved address
    match = /^(.*)\s+\(in .*\)\s+(.*)/.match(r)
    next unless match

    tl = tls[idx]
    l = dump.lines[tl.index]
    l[tl.description_range] = "#{match[1]} #{match[2]}"
    dump.lines[tl.index] = l
  end
end


# @param [Dump] dump
def symbolicate_dump(dump)
  bins2lines = {}
  dump.trace_lines.each do |tl|
    bin_idx = find_binary_idx(dump, tl.address)
    next unless bin_idx
    bins2lines[bin_idx] ||= []
    bins2lines[bin_idx] << tl
  end

  bins2lines.each do |bin_idx, tls|
    bin = dump.binary_images[bin_idx]
    dump_symbolicate(dump, bin, tls)
  end
end


# @param [Dump] dump
def print_dump(dump)
  dump.lines.each do |l|
    puts l
  end
end

# main

filename = nil
$debug = false
user_dsyms = []
ARGV.each do |arg|
  if /--dsym_dir=(.*)/ =~ arg
    # recursive search has unpredictable time characteristics, so max depth 1
    user_dsyms += `find "#{$1.strip}" -name "*.dSYM" -maxdepth 1 2>/dev/null`.split(EOL_REGEX)
    debug "user dsyms: #{user_dsyms}"
  elsif arg == '-d' # output debug info
    $debug = true
  elsif filename
    fail("filename is already specified: #{filename}")
  else
    filename = arg
  end
end

fail('no crash file specified') unless filename

debug "user dsyms:\n#{user_dsyms.join("\n")}"
dump = Dump.new
dump.user_dsyms = user_dsyms.uniq
load_dump(dump, filename)
parse_dump(dump)
symbolicate_dump(dump)
print_dump(dump)