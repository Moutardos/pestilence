NAME			:= Famine

SRC_DIR			:= srcs

SRCS			=	main \
					parse_elf \
					malloc \
					inject \
					str_utils

SRCS			:= ${SRCS:%=${SRC_DIR}/%.s}

OBJ_DIR			:= objs
OBJS			:= ${SRCS:${SRC_DIR}/%.s=${OBJ_DIR}/%.o}

SAMPLE_BIN		:= sample
COMBINED_BIN	:= combined.bin

SAMPLE_SRCS		:= misc/sample.c
COMBINED_SRCS	:= srcs/combined.s

RM				:= ${RM} -r

A				:= nasm
APPFLAGS		:= -f elf64 -g

LD				:= ld
LDFLAGS			:= 

all: $(COMBINED_BIN) $(SAMPLE_BIN) $(NAME)
.PHONY: all

$(NAME): $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $^

$(COMBINED_BIN): $(COMBINED_SRCS)
	${A} -f bin -o $@ $^

$(SAMPLE_BIN): $(SAMPLE_SRCS)
	$(CC) -o $@ $^

${OBJ_DIR}/%.o: ${SRC_DIR}/%.s
	mkdir -p ${@D}
	${A} ${APPFLAGS} $< -o $@

clean:
	$(RM) $(OBJ_DIR)
.PHONY: clean

fclean: clean
	$(RM) $(NAME)
	$(RM) $(SAMPLE_BIN)
	$(RM) $(COMBINED_BIN)
.PHONY: fclean

re: fclean all
.PHONY: re
