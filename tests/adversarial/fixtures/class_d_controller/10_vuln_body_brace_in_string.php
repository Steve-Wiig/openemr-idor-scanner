<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormBraceEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormBraceController extends Controller
{
    public $form;
    function default_action_process()
    {
        $note = "}";
        $this->form = new FormBraceEntity($_POST['id']);
        parent::populate_object($this->form);
        $this->form->persist();
    }
}

$c = new C_FormBraceController();
echo $c->default_action_process();

